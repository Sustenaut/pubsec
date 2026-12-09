"""The repository's Bitwarden settings: pubrules.json's `bitwarden` block.

pubsec owns this block and its version; pubrules only checks that it is well
formed and writes the ./with-secrets and ./pubsec it implies.

    "bitwarden": {
      "version": 1,
      "project": "Sustenaut",
      "also": {"project": "Pub", "names": ["..."]},
      "terraform": {"dir": "infra", "secrets": "map", "names_from": "infra/secrets.tf"},
      "aliases": ["infra/tailscale-aliases.json"],
      "ci_values": {"environment": "terraform", "names": ["example-token"]},
      "signing_keys": [{"path": "corpus/.publet/signing.key",
                        "project": {"id": "PROJECT-UUID", "name": "Pub"}, "name": "pub-signing-key-example"}],
      "github_app": {"id": {"from": "...", "to": "..."}, ...},
      "to_github": [{"from": "...", "to": "...", "kind": "secret"}],
      "org_secrets": {"org": "...", "repositories": ["..."], "app": {"key": {"from": "...", "to": "..."}}}
    }

It holds Bitwarden names and project ids only, never a value.
"""

from __future__ import annotations

import json
from pathlib import Path

FILE = "pubrules.json"
BLOCK = "bitwarden"
VERSION = 1
WHERE = f"{FILE}'s {BLOCK} block"


class Unreadable(Exception):
    """pubrules.json, or its bitwarden block, can't be read as one."""


def of(config: object) -> dict:
    """The block of an already read pubrules.json; {} when it has none."""
    if not isinstance(config, dict):
        raise Unreadable(f"{FILE} is not a JSON object.")
    found = config.get(BLOCK)
    if found is None:
        return {}
    if not isinstance(found, dict):
        raise Unreadable(f"{FILE}: {BLOCK} is not an object.")
    if found.get("version") != VERSION:
        raise Unreadable(f"{WHERE} must be version {VERSION}, which this pubsec reads; "
                         f"it has {json.dumps(found.get('version'))}.")
    return found


def block(root: Path) -> dict:
    """The block of the pubrules.json in `root`; {} when there is no file or no block."""
    path = Path(root) / FILE
    if not path.is_file():
        return {}
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        raise Unreadable(f"{path} is not JSON.") from None
    return of(config)


def project(root: Path) -> str | None:
    """The project the block names; None when it names none. Unreadable when the
    block can't be read, so the caller can say why."""
    named = block(root).get("project")
    return named if isinstance(named, str) and named else None
