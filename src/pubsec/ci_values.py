"""`pubsec ci-values`: the Bitwarden values one GitHub environment's workflow
runs with, sent there as one secret, so that workflow needs no Bitwarden token.

pubrules.json's bitwarden block names them, and the environment:

    "ci_values": {"environment": "terraform", "names": ["some-token", "other-token"]}

    ./pubsec ci-values --check   # what the environment has, writes nothing
    ./pubsec ci-values

They go as the secret PUBSEC_VALUES: JSON, each name with its value and its
last change, as `bws secret list` gives them. `pubsec run` with that variable
in its environment reads the values from it and asks Bitwarden nothing, so a
workflow's command runs as it does through ./with-secrets, with the named
values alone. The last change goes along because Terraform's map mode takes it
as the value's revision, which must be the same from a laptop and from CI.

Any workflow on any branch can read an organization's or a repository's secret,
so this writes to an environment only, and only to one whose deployment
branches are limited: it refuses another, before writing anything.

GitHub never returns a secret's value. `--check` says whether the secret is
there, and whether a named value changed in Bitwarden after it was last sent.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

from .app_secrets import origin, send
from .run import CONFIG, VALUES, Stop, ci_settings, from_bitwarden, revision

API_PATH = re.compile(r"repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.%-]+)*(\?per_page=100)?")
LIMIT = 48 * 1024  # GitHub's, for one secret


def gh(path: str) -> tuple[object | None, str]:
    """What the GitHub API answers for path; None, and what gh said, when it refuses."""
    if not API_PATH.fullmatch(path):
        return None, f"refused to ask gh for {path!r}: not a repository path"
    done = subprocess.run(["gh", "api", path], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        return None, done.stderr.strip() or f"gh exited {done.returncode}"
    try:
        return json.loads(done.stdout), ""
    except ValueError:
        return None, "gh printed something other than JSON"


def limited(repo: str, environment: str) -> None:
    """Stop unless the environment is there and takes only some branches."""
    path = f"repos/{repo}/environments/{quote(environment, safe='')}"
    found, said = gh(path)
    if not isinstance(found, dict):
        raise Stop(f"{repo}'s environment {environment} could not be read: {said}")
    policy = found.get("deployment_branch_policy")
    if not isinstance(policy, dict):
        raise Stop(f"{repo}'s environment {environment} takes any branch, so any pushed workflow could read its "
                   "secrets: limit its deployment branches first.")
    if not policy.get("custom_branch_policies"):
        return  # protected branches only
    listed, said = gh(f"{path}/deployment-branch-policies?per_page=100")
    if not isinstance(listed, dict):
        raise Stop(f"the branches {repo}'s environment {environment} takes could not be read: {said}")
    wide = [str(p.get("name")) for p in listed.get("branch_policies") or [] if "*" in str(p.get("name"))]
    if wide:
        raise Stop(f"{repo}'s environment {environment} takes the branches {', '.join(wide)}: name each branch it "
                   "takes, with no pattern.")


def chosen(secrets: list[dict], names: list[str]) -> list[dict]:
    """The named secrets, in the names' order, each with its value and its last change."""
    by_key = {s.get("key"): s for s in secrets}
    missing = [n for n in names if not by_key.get(n, {}).get("value")]
    if missing:
        raise Stop(f"not in Bitwarden, or empty: {', '.join(missing)}")
    return [{k: by_key[n].get(k) for k in ("key", "value", "revisionDate")} for n in names]


def sent_at(repo: str, environment: str) -> int | None:
    """When the environment's secret was last set, in seconds since 1970; None when it has none."""
    found, said = gh(f"repos/{repo}/environments/{quote(environment, safe='')}/secrets/{VALUES}")
    if isinstance(found, dict):
        when = re.sub(r"\.[0-9]+Z$", "Z", str(found.get("updated_at")))
        try:
            return int(dt.datetime.strptime(when, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC).timestamp())
        except ValueError:
            raise Stop(f"GitHub gave a date pubsec can't read for {VALUES}: {when}") from None
    if "HTTP 404" in said:
        return None
    raise Stop(f"{VALUES} in {repo}'s environment {environment} could not be read: {said}")


def check_sent(repo: str, environment: str, values: list[dict]) -> int:
    at = sent_at(repo, environment)
    where = f"{repo}, environment {environment}"
    if at is None:
        print(f"  MISSING  secret {VALUES} in {where}")
        return 1
    stale = [s["key"] for s in values if revision(s) > at]
    for key in stale:
        print(f"  STALE    {key} changed in Bitwarden after it was sent")
    if stale:
        print("Send them again: ./pubsec ci-values")
        return 1
    print(f"  ok       secret {VALUES} in {where}, sent after each value's last change")
    print("--check: nothing was written. Which names it holds cannot be read back.")
    return 0


def run(root: Path, check: bool) -> int:
    try:
        wanted = ci_settings(root)
        if wanted is None:
            raise Stop(f'{CONFIG} has no ci_values: {{"environment": "...", "names": ["..."]}}')
        environment, names = wanted
        repo = origin()
        limited(repo, environment)
        values = chosen(from_bitwarden(root)[1], names)
        print(f"To {repo}, environment {environment}, as the secret {VALUES}:")
        for s in values:
            print(f"  ok       {s['key']} ({len(str(s['value']))} characters)")
        if check:
            return check_sent(repo, environment, values)
        payload = json.dumps(values, ensure_ascii=False, separators=(",", ":"))
        if len(payload.encode()) > LIMIT:
            raise Stop(f"the {len(values)} values are over GitHub's {LIMIT // 1024} KB for one secret")
        if (refused := send("secret", VALUES, repo, payload, environment)) is not None:
            raise Stop(f"gh refused the secret {VALUES}: {refused}")
    except Stop as stop:
        print(f"pubsec ci-values: {stop}", file=sys.stderr)
        return 1
    print(f"Done: {len(values)} values sent.")
    return 0
