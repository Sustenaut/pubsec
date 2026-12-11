"""Steps for `pubsec app-secrets`, against GitHub repositories integrations' steps
declare and read back (`Given the GitHub repository "o/r" is:`), recorded and
replayed by pubtest's harness. The scratch clone's origin names the scenario's
repository; recording, conftest's hook points it at the test org's."""

from __future__ import annotations

import json
import subprocess

from pytest_bdd import given, parsers, scenarios, then

scenarios("app-secrets.feature")

KEY = "-----BEGIN RSA PRIVATE KEY-----\nTOPSECRETKEYBODY\n-----END RSA PRIVATE KEY-----\n"
VALUES = {"THE_APP_ID": "5551234", "THE_APP_INSTALLATION_ID": "7770001", "THE_APP_KEY": KEY}
OTHER_APP = {"id": {"from": "other-app-id", "to": "OTHER_APP_ID"},
             "installation_id": {"from": "other-app-installation-id", "to": "OTHER_APP_INSTALLATION_ID"},
             "key": {"from": "other-app-key", "to": "OTHER_APP_KEY"}}
MORE = {"OTHER_APP_ID": "5551235", "OTHER_APP_INSTALLATION_ID": "7770002", "OTHER_APP_KEY": KEY.replace("BODY", "BODY2"),
        "PLAIN_TOKEN": "xoxb-plain-token-value", "PLAIN_USER": "U12345USER",
        "THE_APP_CLIENT_ID": "Iv23liR3RvIw58sFy12M"}
BLOCK = {"id": {"from": "the-app-id", "to": "THE_APP_ID"},
         "installation_id": {"from": "the-app-installation-id", "to": "THE_APP_INSTALLATION_ID"},
         "key": {"from": "the-app-key", "to": "THE_APP_KEY"}}

def _argvs(pubtest_ctx) -> list[str]:
    """Each program run the scenario's code made, as one line: recording, what it ran;
    replaying, the recorded runs it used."""
    from pubtest.steps.integrations import tape  # noqa: PLC0415
    return [" ".join(entry.get("request", {}).get("argv") or []) for entry in tape(pubtest_ctx).made()
            if entry.get("kind") == "program"]


@given(parsers.parse('a clone of "{slug}" whose github_app block names an app'))
def clone(repo, slug):
    _clone(repo, slug, {"github_app": BLOCK})


@given(parsers.parse('a clone of "{slug}" whose github_app block names an app and its client id'))
def clone_client_id(repo, slug):
    _clone(repo, slug, {"github_app": {**BLOCK, "client_id": {"from": "the-app-client-id",
                                                              "to": "THE_APP_CLIENT_ID"}}})


def _clone(repo, slug, config):
    (repo / "pubrules.json").write_text(json.dumps({"kind": "utility", "bitwarden": {"version": 1, **config}}))
    subprocess.run(["git", "init", "-q", "."], cwd=repo, check=True)
    subprocess.run(["git", "remote", "add", "origin", f"https://github.com/{slug}.git"], cwd=repo, check=True)


@given(parsers.parse('a clone of "{slug}" that names two apps and two other values'))
def clone_many(repo, slug):
    _clone(repo, slug, {"github_app": [BLOCK, OTHER_APP], "to_github": [
        {"from": "plain-token", "to": "PLAIN_TOKEN", "kind": "secret"},
        {"from": "plain-user", "to": "PLAIN_USER", "kind": "variable"}]})


@given(parsers.parse('a clone of "{slug}" whose to_github list has "{name}" in the environment "{environment}", and in the repository'))
def clone_environment(repo, slug, name, environment):
    _clone(repo, slug, {"to_github": [
        {"from": "plain-token", "to": name, "kind": "secret", "environment": environment},
        {"from": "plain-user", "to": name, "kind": "secret"}]})


@given(parsers.parse('a clone of "{slug}" that names only "{name}" as a secret'))
def clone_one(repo, slug, name):
    _clone(repo, slug, {"to_github": [{"from": name, "to": "PLAIN_TOKEN", "kind": "secret"}]})


@given("Bitwarden has all those values")
def has_those(env):
    env.update(VALUES)
    env.update(MORE)


@given("Bitwarden has all four values")
def has_four(env):
    env.update(VALUES, THE_APP_CLIENT_ID=MORE["THE_APP_CLIENT_ID"])


@given("Bitwarden has all three values")
def has_all(env):
    env.update(VALUES)


@given(parsers.parse("Bitwarden's \"{name}\" is {what}"))
def is_what(env, name, what):
    variable = name.upper().replace("-", "_")
    if what == "missing":
        del env[variable]
    else:
        env[variable] = "" if what == "empty" else what.strip('"')


@given("its pubrules.json has a sound github_app block")
def sound(repo):
    config = json.loads((repo / "pubrules.json").read_text())
    config["bitwarden"] = {"version": 1, **config.get("bitwarden", {}), "github_app": BLOCK}
    (repo / "pubrules.json").write_text(json.dumps(config))


@then("no value is printed or on a command line")
def no_value(pubtest_ctx, result):
    runs = _argvs(pubtest_ctx)
    for value in {**VALUES, **MORE}.values():
        assert value.strip() not in result.stdout + result.stderr
        assert "TOPSECRETKEYBODY" not in result.stdout + result.stderr
        for run in runs:
            assert value.strip() not in run, run
