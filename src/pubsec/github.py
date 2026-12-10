"""GitHub, as pubsec's own commands call it (app-secrets, ci-values, org-secrets):
every call through integrations.clients.gh, `gh api` and `gh secret|variable set` on
one Caller, live, or under pubtest replayed or recorded. A value is on gh's standard
input, never an argument. The walk's types call GitHub through pubdeploy's ctx.gh and
ctx.send, which are the same client."""

from __future__ import annotations

import re
import subprocess
from functools import cache
from pathlib import Path

from integrations.calls import Caller, Unavailable
from integrations.clients.gh import GhRefused, gh_api, gh_set

__all__ = ["FAILED", "GhRefused", "Unavailable", "api", "caller", "said", "set_value"]

# What a GitHub call raises: GitHub (or gh) said no, with the HTTP status when gh named
# one; or GitHub could not be asked at all (gh is not installed, or every try timed out).
FAILED = (GhRefused, Unavailable)
SLUG = re.compile(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def _slug(root: Path) -> str:
    """OWNER/NAME of the repository here, as origin names it; else the folder's name."""
    proc = subprocess.run(["git", "-C", str(root), "remote", "get-url", "origin"],
                          capture_output=True, text=True, check=False)
    m = SLUG.search(proc.stdout.strip())
    return m.group(1) if m else root.name


@cache
def caller() -> Caller:
    """The Caller pubsec makes its GitHub calls through, on behalf of the repository here."""
    return Caller(_slug(Path.cwd()), "pubsec")


def api(method: str, path: str, body: object = None) -> object:
    """One `gh api` call: its JSON, or None when it is empty. Raises one of FAILED."""
    return gh_api(caller(), method, path, body)


def set_value(kind: str, name: str, repo: str | None, value: str, environment: str | None = None, *,
              org: str | None = None, store: bool = True) -> str | None:
    """`gh secret|variable set`, the value on standard input (see integrations.clients.gh.gh_set)."""
    return gh_set(caller(), kind, name, repo, value, environment, org=org, store=store)


def said(error: Exception) -> str:
    """What a failed GitHub call says, without the plugin and operation it was."""
    return getattr(error, "detail", None) or str(error)
