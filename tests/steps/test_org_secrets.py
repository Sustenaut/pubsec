"""Steps for `pubsec org-secrets`, against the GitHub organisation and repositories
integrations' steps declare and read back (`Given the GitHub organisation "o" holds:`),
recorded in the test org and replayed by pubtest's harness. Recording, conftest's hook
writes pubrules.json's names as the test org's before the first When."""

from __future__ import annotations

import json

from integrations.testing.github import declare
from pytest_bdd import given, parsers, scenarios, then

scenarios("org-secrets.feature")

KEY = "-----BEGIN RSA PRIVATE KEY-----\nTOPSECRETKEYBODY\n-----END RSA PRIVATE KEY-----"
CLIENT_ID = "Iv23liDataReader01"
VALUES = {"DATA_READER_CLIENT_ID": CLIENT_ID, "DATA_READER_KEY": KEY}
BLOCK = {"org": "example-org", "repositories": ["pubpr"],
         "app": {"client_id": {"from": "data-reader-client-id", "to": "DATA_APP_CLIENT_ID"},
                 "key": {"from": "data-reader-key", "to": "DATA_APP_KEY"}}}


def _argvs(pubtest_ctx) -> list[list[str]]:
    """Each program run the scenario's code made: recording, what it ran; replaying, the
    recorded runs it used."""
    from pubtest.steps.integrations import tape  # noqa: PLC0415
    return [list(entry.get("request", {}).get("argv") or []) for entry in tape(pubtest_ctx).made()
            if entry.get("kind") == "program"]


def _method(argv: list[str]) -> str | None:
    return argv[argv.index("-X") + 1] if "api" in argv[:2] and "-X" in argv else None


def _writes(pubtest_ctx) -> list[list[str]]:
    return [a for a in _argvs(pubtest_ctx) if _method(a) not in (None, "GET") or a[1:3] == ["secret", "set"]]


@given("a pubrules.json whose org_secrets block names an app's client id and key for pubpr")
def config(repo):
    (repo / "pubrules.json").write_text(json.dumps({"kind": "utility", "bitwarden": {"version": 1, "org_secrets": BLOCK}}))


@given(parsers.parse("a pubrules.json whose org_secrets block reads {text}"))
def config_text(repo, text):
    (repo / "pubrules.json").write_text(json.dumps({"kind": "utility", "bitwarden": {"version": 1, "org_secrets": json.loads(text)}}))


@given(parsers.parse('the GitHub repositories "{names}" of "{owner}"'))
def repositories_of(ctx, request, names, owner):
    for name in names.split(","):
        declare(ctx, f"{owner}/{name}", {"files": {"README.md": f"{name}\n"}}, request)


@given("Bitwarden has both values")
def both(env):
    env.update(VALUES)
    # GitHub's lag on an add is tried again without waiting here.
    env["PUBSEC_ORG_SECRETS_WAIT"] = "0"


@given(parsers.parse("Bitwarden's \"{name}\" is {what}"))
def is_what(env, name, what):
    variable = name.upper().replace("-", "_")
    if what == "missing":
        del env[variable]
    else:
        env[variable] = what.strip('"')


@given(parsers.parse('GitHub answers 404 to the first {count:d} adds of a repository to the variable "{name}"'))
def lags(pubtest_ctx, count, name):
    """gh fails as it does on GitHub's 404, for the first `count` adds: the same in a
    recording (they never reach GitHub) and its replay."""
    from pubtest.steps.integrations import tape  # noqa: PLC0415
    for nth in range(1, count + 1):
        tape(pubtest_ctx).program_fault("gh", "exit 1", f"api -X PUT ** orgs/*/actions/variables/{name}/repositories/*",
                                        nth=str(nth), stderr="gh: Not Found (HTTP 404)\n")


@then(parsers.parse('gh sealed the secret "{name}" to {org}\'s key, printing only the sealed box'))
def sealed(pubtest_ctx, name, org):
    runs = _argvs(pubtest_ctx)
    assert any(a[1:4] == ["secret", "set", name] and "--no-store" in a and org in a for a in runs), runs
    assert any(_method(a) == "PUT" and any(w.endswith(f"/actions/secrets/{name}") for w in a) for a in runs), runs


@then("no selection was replaced: repositories were added one at a time")
def added_alone(pubtest_ctx):
    runs = _argvs(pubtest_ctx)
    assert not any("--repos" in a or "-r" in a for a in runs), runs
    assert "DELETE" not in [_method(a) for a in runs], runs


@then("gh wrote nothing")
def wrote_nothing(pubtest_ctx):
    assert _writes(pubtest_ctx) == []


@then("no value is printed or on a command line")
def no_value(pubtest_ctx, result):
    printed = result.stdout + result.stderr
    assert "TOPSECRETKEYBODY" not in printed
    assert CLIENT_ID not in printed
    for argv in _argvs(pubtest_ctx):
        line = " ".join(argv)
        assert "TOPSECRETKEYBODY" not in line and CLIENT_ID not in line, argv
