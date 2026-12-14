"""Steps for `also`: named values from a second project, against a stand-in bws and a
stand-in bitwarden_sdk, which log what they were asked. bws lists only the project a
token's own name says it may, and refuses to list the second one's values."""

from __future__ import annotations

import json
import os
import pty
import select
import subprocess
import sys
import time

import pytest
from conftest import bitwarden_block
from pubtest.core import Result
from pytest_bdd import given, parsers, scenarios, then, when

scenarios("second-project.feature")

WHEN = "2026-10-13T11:00:00.123Z"
REVISION = 1791889200
SEES = {"both-tok": ["team", "keys"], "team-tok": ["team"], "key-tok": ["keys"]}

BWS = f"""#!{sys.executable}
import json, os, sys
state = json.load(open(os.environ["STATE"]))
args, tok = sys.argv[1:], os.environ.get("BWS_ACCESS_TOKEN", "")
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({{"tool": "bws", "args": args[:3]}}) + "\\n")
sees = state["sees"].get(tok)
if sees is None:
    sys.exit("invalid token")
if args[:2] == ["project", "list"]:
    print(json.dumps([{{"id": "id-" + p, "name": p, "organizationId": "org"}} for p in sees]))
elif args[:2] == ["secret", "list"]:
    if args[2] != "id-team":
        sys.exit("the stand-in bws lists the second project's values for no one")
    print(json.dumps([s for s in state["secrets"] if s["project"] == "team"]))
elif args[:2] == ["secret", "get"]:
    found = [s for s in state["secrets"] if s["id"] == args[2] and s["project"] in sees]
    if not found or found[0]["key"] in state["refuse"]:
        sys.exit("refused")
    print(json.dumps(found[0]))
else:
    sys.exit(2)
"""

SDK = """
import json, os

class Answer:
    def __init__(self, data=None, success=True, error_message=None):
        self.data, self.success, self.error_message = data, success, error_message

class Held:
    def __init__(self, s):
        self.id, self.key, self.project_ids = s["id"], s["key"], ["id-" + s["project"]]

class Data:
    def __init__(self, data):
        self.data = data

class Auth:
    def login_access_token(self, token, state_file=None):
        return Answer()

class Secrets:
    def list(self, organization):
        state = json.load(open(os.environ["STATE"]))
        with open(os.environ["FAKE_LOG"], "a") as log:
            log.write(json.dumps({"tool": "sdk", "call": "list", "organization": organization}) + "\\n")
        if state.get("refuse_list"):
            return Answer(success=False, error_message="no")
        return Answer(Data([Held(s) for s in state["secrets"]]))

class BitwardenClient:
    def auth(self):
        return Auth()

    def secrets(self):
        return Secrets()
"""

SHOW = "import json, os; json.dump(dict(os.environ), open(os.environ['SHOW_ENV'], 'w'))"


@pytest.fixture
def fake(tmp_path, env):
    root = tmp_path / "fake"
    (root / "bin").mkdir(parents=True)
    for name, text in (("bws", BWS),):
        (root / "bin" / name).write_text(text)
        (root / "bin" / name).chmod(0o755)
    sdk = root / "sdk" / "bitwarden_sdk"
    sdk.mkdir(parents=True)
    (sdk / "__init__.py").write_text(SDK)
    # pubtest's child hook stays on PYTHONPATH, so pubsec reports the recorded calls it used.
    env.update({"PATH": f"{root / 'bin'}{os.pathsep}{os.environ['PATH']}",
                "PYTHONPATH": os.pathsep.join(p for p in (str(root / "sdk"), os.environ.get("PYTHONPATH")) if p),
                "STATE": str(root / "state.json"), "FAKE_LOG": str(root / "log"), "SHOW_ENV": str(root / "seen.json"), "PUBSEC_VALUES": None})
    return root


def change(path, how):
    path.write_text(json.dumps(how(json.loads(path.read_text()) if path.exists() else {})))


def held(project, key, value, number):
    return {"id": f"{project}-{key}-{number}", "key": key, "value": value, "revisionDate": WHEN, "project": project}


@given(parsers.parse('a repository that reads the project "{project}", and also "{a}" and "{b}" from "{other}"'))
def repository(repo, fake, project, a, b, other):
    bitwarden_block(repo, lambda _: {"project": project, "also": {"project": other, "names": [a, b]}})
    subprocess.run(["git", "init", "-q", "."], cwd=repo, check=True)
    subprocess.run(["git", "remote", "add", "origin", "https://github.com/example-org/thing.git"], cwd=repo, check=True)


@given(parsers.parse('"team" holds "{a}", and "keys" holds "{b}", "{c}" and "{d}"'))
def holdings(fake, a, b, c, d):
    secrets = [held("team", a, f"hush-{a}", 1), *(held("keys", k, f"hush-{k}", 1) for k in (b, c, d))]
    change(fake / "state.json", lambda _: {"sees": SEES, "secrets": secrets, "refuse": []})


@given(parsers.parse('"team" also holds "{name}" as another value'))
def in_both(fake, name):
    change(fake / "state.json", lambda s: {**s, "secrets": [*s["secrets"], held("team", name, "older", 2)]})


@given(parsers.parse('"keys" has no "{name}"'))
def has_no(fake, name):
    change(fake / "state.json", lambda s: {**s, "secrets": [x for x in s["secrets"] if x["key"] != name]})


@given(parsers.parse('"keys" has two secrets named "{name}"'))
def has_two(fake, name):
    change(fake / "state.json", lambda s: {**s, "secrets": [*s["secrets"], held("keys", name, "other", 2)]})


@given(parsers.parse('"keys" refuses to give "{name}"'))
def refuses(fake, name):
    change(fake / "state.json", lambda s: {**s, "refuse": [name]})


@given('"keys" refuses to list its secrets')
def refuses_list(fake):
    change(fake / "state.json", lambda s: {**s, "refuse_list": True})


@given(parsers.parse("the bitwarden block's also is {text}"))
def also_is(repo, text):
    bitwarden_block(repo, lambda c: {**c, "also": json.loads(text)})


@given(parsers.parse('Terraform takes its secrets as a map of "{name}"'))
def as_map(repo, name):
    (repo / "secrets.tf").write_text(f'locals {{\n  secrets = {{\n    "{name}" = "a key",\n  }}\n}}\n')
    bitwarden_block(repo, lambda c: {**c, "terraform": {"secrets": "map", "names_from": "secrets.tf"}})


@given(parsers.parse('ci_values names "{a}" and "{b}", for an environment limited to main'))
def ci(repo, a, b):
    bitwarden_block(repo, lambda c: {**c, "ci_values": {"environment": "terraform", "names": [a, b]}})


@given("PUBSEC_VALUES holds both")
def values(env):
    env["PUBSEC_VALUES"] = json.dumps([{k: held("x", n, f"hush-{n}", 1)[k] for k in ("key", "value", "revisionDate")}
                                       for n in ("app-key", "dns-token")])


PUBSEC = [sys.executable, "-m", "pubsec.cli"]
RUN = [*PUBSEC, "run", "--", sys.executable, "-c", SHOW]


def piped(pubtest_ctx, repo, argv):
    """Run in a session of its own, so no terminal is there to ask."""
    pubtest_ctx.acting()
    done = subprocess.run(argv, cwd=repo, input="", capture_output=True, text=True, timeout=60, start_new_session=True,
                          check=False)
    return pubtest_ctx.ran(Result(code=done.returncode, stdout=done.stdout, stderr=done.stderr, argv=argv))


@when("the command runs with a token that sees both projects", target_fixture="result")
def sees_both(pubtest_ctx, repo, env, fake):
    env["BWS_ACCESS_TOKEN"] = "both-tok"
    return piped(pubtest_ctx, repo, RUN)


@when('the command runs with a token that sees only "team", and no terminal', target_fixture="result")
def sees_one(pubtest_ctx, repo, env, fake):
    env["BWS_ACCESS_TOKEN"] = "team-tok"
    return piped(pubtest_ctx, repo, RUN)


@when("the command runs with no token", target_fixture="result")
def no_token(pubtest_ctx, repo, env, fake):
    env["BWS_ACCESS_TOKEN"] = None
    return piped(pubtest_ctx, repo, RUN)


@when('"pubsec ci-values" runs with a token that sees both projects', target_fixture="result")
def sends(pubtest_ctx, repo, env, fake):
    env["BWS_ACCESS_TOKEN"] = "both-tok"
    return piped(pubtest_ctx, repo, [*PUBSEC, "ci-values"])


@when(parsers.re(r'the command runs with a token that sees only "team", and the token "(?P<typed>[^"]*)" is typed'),
      target_fixture="result")
def types_second(pubtest_ctx, repo, env, fake, typed):
    env["BWS_ACCESS_TOKEN"] = "team-tok"
    return at_a_terminal(pubtest_ctx, repo, [typed])


@when(parsers.re(r'the command runs with no token kept, and the tokens? (?P<typed>".*") (?:is|are) typed'), target_fixture="result")
def types_first(pubtest_ctx, repo, env, fake, typed):
    env["BWS_ACCESS_TOKEN"] = None
    return at_a_terminal(pubtest_ctx, repo, [t.strip('" ') for t in typed.split(" and ")])


def at_a_terminal(pubtest_ctx, repo, answers):
    """In a terminal of its own, each answer typed once its prompt is there."""
    pubtest_ctx.acting()
    pid, terminal = pty.fork()
    if pid == 0:  # pragma: no cover - the child becomes pubsec
        try:
            os.chdir(repo)
            os.execvp(RUN[0], RUN)
        finally:
            os._exit(70)  # never back into the suite
    said, answered, until = b"", 0, time.monotonic() + 60
    while time.monotonic() < until:
        if select.select([terminal], [], [], 0.2)[0]:
            try:
                chunk = os.read(terminal, 4096)
            except OSError:  # the terminal's other end is gone: it ended
                break
            if not chunk:
                break
            said += chunk
        if answered < len(answers) and said.count(b"(hidden, and not kept): ") > answered:
            time.sleep(0.2)  # getpass turns the echo off just after its prompt
            os.write(terminal, f"{answers[answered]}\n".encode())
            answered += 1
    os.close(terminal)  # which ends it, when it is still there
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    text = said.decode("utf-8", "replace")
    return pubtest_ctx.ran(Result(code=code, stdout=text, stderr=text, argv=RUN))


def seen(fake):
    return json.loads((fake / "seen.json").read_text())


def log(fake):
    path = fake / "log"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@then(parsers.parse('the command sees "{a}", "{b}" and "{c}"'))
def sees_three(fake, a, b, c):
    assert {n: seen(fake).get(n) for n in (a, b, c)} == {n: f"hush-{n.lower().replace('_', '-')}" for n in (a, b, c)}


@then(parsers.parse('the command does not see "{name}"'))
def does_not_see(fake, name):
    assert name not in seen(fake)
    assert "hush-signing-key" not in seen(fake).values()


@then(parsers.parse('Bitwarden was asked for "{a}" and "{b}" of "keys", each by its id, and listed only "team"'))
def asked(fake, a, b):
    bws = [r["args"] for r in log(fake) if r["tool"] == "bws"]
    assert [x for x in bws if x[:2] == ["secret", "get"]] == [["secret", "get", f"keys-{n}-1"] for n in (a, b)]
    assert [x for x in bws if x[:2] == ["secret", "list"]] == [["secret", "list", "id-team"]]
    assert [r for r in log(fake) if r["tool"] == "sdk"] == [{"tool": "sdk", "call": "list", "organization": "org"}]


@then(parsers.parse('the command sees PUBRULES_SECRETS_PROJECT as "{project}"'))
def marker(fake, project):
    assert seen(fake)["PUBRULES_SECRETS_PROJECT"] == project


@then(parsers.parse('the terminal was asked for a token that may read "{project}", and did not show "{token}"'))
def asked_hidden(result, project, token):
    assert f"may read {project} (hidden" in result.stdout
    assert token not in result.stdout


@then(parsers.parse('the command\'s BWS_ACCESS_TOKEN is the one in use, and "{token}" is nowhere in its environment'))
def not_given(fake, token):
    assert seen(fake)["BWS_ACCESS_TOKEN"] == "team-tok"
    assert token not in json.dumps(seen(fake))


@then(parsers.parse('the terminal says "{text}"'))
def terminal_says(result, text):
    assert text in result.stdout, result.stdout


@then("the command sees DNS_TOKEN as the second project's")
def second_wins(fake):
    assert seen(fake)["DNS_TOKEN"] == "hush-dns-token"


@then(parsers.parse('Terraform\'s maps hold "{name}" with its revision'))
def maps(fake, name):
    assert json.loads(seen(fake)["TF_VAR_secret_values"]) == {name: f"hush-{name}"}
    assert json.loads(seen(fake)["TF_VAR_secret_revisions"]) == {name: REVISION}


@given(parsers.parse('the scratch directory is a clone of "{slug}", whose environment "{environment}" deploys from main'))
def clone(ctx, request, repo, slug, environment):
    """The repository ci-values sends to, as integrations' GitHub world; recording,
    conftest's hook points origin at the test org's."""
    from integrations.testing.github import declare  # noqa: PLC0415
    declare(ctx, slug, {"files": {"README.md": "thing\n"}, "environments": {environment: {"branches": ["main"]}}}, request)
    if not (repo / ".git").is_dir():
        subprocess.run(["git", "init", "-q", "."], cwd=repo, check=True)
    url = f"https://github.com/{slug}.git"
    if subprocess.run(["git", "remote", "add", "origin", url], cwd=repo, check=False).returncode:
        subprocess.run(["git", "remote", "set-url", "origin", url], cwd=repo, check=True)


@then(parsers.parse('"gh" was run once, setting the secret PUBSEC_VALUES in the environment "{environment}" of "{slug}"'))
def was_set(pubtest_ctx, environment, slug):
    from pubtest.steps.integrations import tape  # noqa: PLC0415
    runs = [list(e.get("argv") or []) for e in tape(pubtest_ctx).made() if e.get("kind") == "program"]
    sets = [argv[1:] for argv in runs if argv[1:3] == ["secret", "set"]]
    assert sets == [["secret", "set", "PUBSEC_VALUES", "-R", slug, "--env", environment]], sets


@then("Bitwarden was asked for nothing")
def asked_nothing(fake):
    assert log(fake) == []


@then("the command did not run")
def did_not_run(fake):
    assert not (fake / "seen.json").exists()


@given("the bitwarden block has no also")
def no_also(repo):
    bitwarden_block(repo, lambda c: {k: v for k, v in c.items() if k != "also"})


@given(parsers.parse('the repository\'s .env holds "{line}"'))
def dotenv(repo, line):
    (repo / ".env").write_text(f"{line}\n")


@then(parsers.parse('the command sees "{name}" alone of the secrets, and no BWS_ACCESS_TOKEN'))
def one_and_no_token(fake, name):
    assert sorted(n for n, v in seen(fake).items() if v.startswith("hush-")) == [name]
    assert "BWS_ACCESS_TOKEN" not in seen(fake)


@then("the command sees no BWS_ACCESS_TOKEN")
def no_token_shown(fake):
    assert "BWS_ACCESS_TOKEN" not in seen(fake)
    assert not {"both-tok", "team-tok", "key-tok"} & set(seen(fake).values())


@then(parsers.parse("the terminal was asked {n:d} time"))
@then(parsers.parse("the terminal was asked {n:d} times"))
def asked_times(result, n):
    assert result.stdout.count("(hidden, and not kept): ") == n, result.stdout


@then(parsers.parse('the terminal did not show "{token}"'))
def not_shown(result, token):
    assert token not in result.stdout
