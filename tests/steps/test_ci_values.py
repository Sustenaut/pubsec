"""Steps for `pubsec ci-values` and the run that reads what it sends: GitHub is
integrations' declared repositories (`Given the GitHub repository "o/r" is:`),
recorded and replayed by pubtest's harness; bws is a stand-in on PATH."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys

import pytest
from conftest import bitwarden_block
from pubtest.steps.programs import run_command
from pytest_bdd import given, parsers, scenarios, then, when

scenarios("ci-values.feature")

WHEN = "2026-10-13T11:00:00.123Z"
VALUES = {"HCLOUD_TOKEN": "hush-hcloud", "linear-api-key": "hush-linear", "other-secret": "hush-other"}

FAKE_BWS = """#!/bin/sh
case "$1 $2" in
"project list") echo '[{"id": "p1", "name": "infra"}]' ;;
"secret list") cat "$BWS_SECRETS" ;;
*) exit 2 ;;
esac
"""


@pytest.fixture
def fake(tmp_path, repo, env):
    root = tmp_path / "fake"
    (root / "bin").mkdir(parents=True)
    for name, text in (("bws", FAKE_BWS),):
        (root / "bin" / name).write_text(text)
        (root / "bin" / name).chmod(0o755)
    env.update({"PATH": f"{root / 'bin'}{os.pathsep}{os.environ['PATH']}", "BWS_SECRETS": str(root / "secrets.json"),
                "BWS_ACCESS_TOKEN": "tok", "PUBSEC_VALUES": None, "SHOW_ENV": str(root / "seen.json")})
    return root


def change(path, how):
    path.write_text(json.dumps(how(json.loads(path.read_text()) if path.exists() else None)))


def ci(repo, how):
    def put(settings):
        settings["ci_values"] = how(settings.get("ci_values"))
        return settings
    bitwarden_block(repo, put)


def listed(names=VALUES):
    return [{"id": f"id-{k}", "key": k, "value": VALUES[k], "revisionDate": WHEN, "note": ""} for k in names]


@given(parsers.parse('a clone of "{slug}" whose environment "{environment}" gets "{a}" and "{b}"'))
def clone(repo, fake, slug, environment, a, b):
    (repo / "infra").mkdir()
    (repo / "infra" / "secrets.tf").write_text('locals {\n  secrets = {\n    "linear-api-key" = "a key",\n  }\n}\n')
    bitwarden_block(repo, lambda _: {
        "project": "infra", "terraform": {"dir": "infra", "secrets": "map", "names_from": "infra/secrets.tf"},
        "ci_values": {"environment": environment, "names": [a, b]}})
    subprocess.run(["git", "init", "-q", "."], cwd=repo, check=True)
    subprocess.run(["git", "remote", "add", "origin", f"https://github.com/{slug}.git"], cwd=repo, check=True)


@given('Bitwarden holds both, and "other-secret", which is not named')
def bitwarden(fake):
    (fake / "secrets.json").write_text(json.dumps(listed()))


@given(parsers.parse('Bitwarden changed "{name}" at "{when_}"'))
def changed(fake, name, when_):
    change(fake / "secrets.json", lambda had: [{**s, "revisionDate": when_} if s["key"] == name else s for s in had])


@given(parsers.parse('ci_values also names "{name}"'))
def also(repo, name):
    ci(repo, lambda had: {**had, "names": [*had["names"], name]})


@given(parsers.parse("ci_values is {text}"))
def ci_is(repo, text):
    ci(repo, lambda _: json.loads(text))


@given(parsers.parse('the value of "{name}" is {size:d} characters'))
def long_value(fake, name, size):
    change(fake / "secrets.json", lambda had: [{**s, "value": "x" * size} if s["key"] == name else s for s in had])


@given("PUBSEC_VALUES holds what ci-values sends")
def holds(env, fake):
    env["PUBSEC_VALUES"] = json.dumps([{k: s[k] for k in ("key", "value", "revisionDate")}
                                       for s in listed(["HCLOUD_TOKEN", "linear-api-key"])])


@given(parsers.parse("PUBSEC_VALUES is {text}"))
def values_are(env, text):
    env["PUBSEC_VALUES"] = text


@when('"pubsec run" runs a command that shows its environment, without bws', target_fixture="result")
def shows(pubtest_ctx, fake, env):
    (fake / "bin" / "bws").write_text("#!/bin/sh\necho bws was called >&2\nexit 9\n")
    show = "import json,os; json.dump(dict(os.environ), open(os.environ['SHOW_ENV'], 'w'))"
    return run_command(pubtest_ctx, shlex.join(["pubsec", "run", "--", sys.executable, "-c", show]), None)


def runs(pubtest_ctx) -> list[list[str]]:
    """Each program run the scenario's code made: recording, what it ran; replaying, the
    recorded runs it used."""
    from pubtest.steps.integrations import tape  # noqa: PLC0415
    return [list(e.get("request", {}).get("argv") or []) for e in tape(pubtest_ctx).made() if e.get("kind") == "program"]


@then(parsers.parse('"gh" was run once, setting the secret PUBSEC_VALUES in the environment "{environment}" of "{slug}"'))
def was_set(pubtest_ctx, environment, slug):
    sets = [argv[1:] for argv in runs(pubtest_ctx) if argv[1:3] == ["secret", "set"]]
    assert sets == [["secret", "set", "PUBSEC_VALUES", "-R", slug, "--env", environment]], sets


@then("no value is printed or on a command line")
def hushed(pubtest_ctx, result):
    said = result.stdout + result.stderr + json.dumps(runs(pubtest_ctx))
    assert not [v for v in VALUES.values() if v in said]


@then("nothing was sent")
def nothing(pubtest_ctx):
    assert not [argv for argv in runs(pubtest_ctx) if argv[1:3] == ["secret", "set"]]


@then("the command sees HCLOUD_TOKEN as Bitwarden's value, and linear-api-key in Terraform's maps with its revision")
def seen(fake):
    got = json.loads((fake / "seen.json").read_text())
    assert got["HCLOUD_TOKEN"] == VALUES["HCLOUD_TOKEN"]
    assert json.loads(got["TF_VAR_secret_values"]) == {"linear-api-key": VALUES["linear-api-key"]}
    assert json.loads(got["TF_VAR_secret_revisions"]) == {"linear-api-key": 1791889200}
    assert "OTHER_SECRET" not in got


@then("the command sees neither PUBSEC_VALUES, BWS_ACCESS_TOKEN nor PUBRULES_SECRETS_PROJECT")
def unseen(fake):
    got = json.loads((fake / "seen.json").read_text())
    assert not {"PUBSEC_VALUES", "BWS_ACCESS_TOKEN", "PUBRULES_SECRETS_PROJECT"} & set(got)


@then("the command did not run")
def did_not_run(fake):
    assert not (fake / "seen.json").exists()


@then("stdout is empty")
def quiet(result):
    assert result.stdout == ""
