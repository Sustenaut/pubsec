"""`pubsec run`: run one command with the repository's secrets in its environment.

    pubsec run [--cwd DIR] -- COMMAND [ARGS...]
    ./pubsec run -- terraform plan

What the managed ./with-secrets does: pubrules writes it as one line,
`exec ./pubsec run --cwd "$PWD" -- "$@"`. The repository's settings are its
pubrules.json's `bitwarden` block (config.py), in the directory pubsec runs in
(./pubsec runs it in the repository's root). The command runs there too, or in --cwd.

The secrets are read from a Bitwarden Secrets Manager project with the bws
CLI, using a read-only machine account's access token: BWS_ACCESS_TOKEN if set,
else the line BWS_ACCESS_TOKEN=... in the repository's .env, which git must
ignore, else one typed at the terminal for this run, which the command does not get. They exist only in the command's process and what it starts: nothing is
written to disk, and the calling shell never holds them.

The block's settings (project, terraform.dir, terraform.secrets
"declared" or "map" with terraform.names_from, also and aliases) are in pubsec's
README, "Services: ./with-secrets". Every secret not sent some other way is
exported under its name in upper case, with "-" as "_", and
PUBRULES_SECRETS_PROJECT names the project they came from.

`also` takes named values from a second project: see `named`.

Where PUBSEC_VALUES is set, as in a workflow whose environment `pubsec
ci-values` sent it to, the values the block's ci_values names come from
it instead: no token, no bws, and no PUBRULES_SECRETS_PROJECT.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from . import config

CONFIG = config.WHERE
USAGE = "usage: pubsec run [--cwd DIR] -- COMMAND [ARGS...]"
NAME = re.compile(r"[A-Z][A-Z0-9_]*")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")  # any environment variable's, inherited ones too
UPPER = str.maketrans("abcdefghijklmnopqrstuvwxyz-", "ABCDEFGHIJKLMNOPQRSTUVWXYZ_")
TOKEN_LINE = re.compile(r"(export\s+)?BWS_ACCESS_TOKEN\s*=\s*(?P<value>.*)")
VARIABLE = re.compile(r'variable "([a-z0-9_]+)".*')
VALUES = "PUBSEC_VALUES"  # ci_values.py: the environment's secret a workflow's run reads instead of Bitwarden
LISTED = re.compile(r'\s*"([a-z0-9-]*)"\s*=\s*"[^"]*",*\s*')
BWS_MISSING = ("bws is not installed: bws from https://github.com/bitwarden/sdk-sm/releases "
               "(or cargo install bws --locked).")


class Stop(Exception):
    """Something that ends the run before the command, with what to tell the person running it."""


def _raw(value: object) -> str:
    """A JSON value as `jq -r` prints it, inside $(...), which drops trailing newlines:
    with-secrets has always exported values that way."""
    text = value if isinstance(value, str) else json.dumps(value)
    return text.rstrip("\n")


def _block(root: Path) -> dict:
    """The bitwarden block, which must be there and name a project."""
    try:
        data = config.block(root)
    except config.Unreadable as error:
        raise Stop(str(error)) from None
    if not data:
        raise Stop(f"{root / config.FILE} has no {config.BLOCK} block: it names the Bitwarden project to read "
                   "(see pubsec's README, \"Services: ./with-secrets\").")
    return data


def settings(root: Path) -> tuple[str, str, str, str, dict[str, str]]:
    """The project, Terraform's directory, mode and names file, and the aliases, checked."""
    data = _block(root)
    terraform = data.get("terraform") or {}
    if not isinstance(terraform, dict):
        raise Stop(f"{CONFIG}: terraform is not an object.")
    project = _raw(data.get("project") or "")
    tf_dir = _raw(terraform.get("dir") or "")
    tf_mode = _raw(terraform.get("secrets") or "")
    names_from = _raw(terraform.get("names_from") or "")
    if not project:
        raise Stop(f"{CONFIG} names no project.")
    if tf_mode == "map":
        if not names_from or not (root / names_from).is_file():
            raise Stop(f'{CONFIG}: terraform.secrets "map" needs terraform.names_from, a file listing the names.')
    elif tf_mode not in ("", "declared"):
        raise Stop(f'{CONFIG}: terraform.secrets is "declared" or "map", not "{tf_mode}".')

    files = data.get("aliases") or []
    if not isinstance(files, list):
        raise Stop(f"{CONFIG}: aliases is a list of files.")
    aliases: dict[str, str] = {}
    for file in files:
        if not file:
            continue
        if not (root / file).is_file():
            raise Stop(f"{CONFIG}: the aliases file {file} does not exist.")
        try:
            more = json.loads((root / file).read_text(encoding="utf-8")).get("aliases") or {}
            if not isinstance(more, dict):
                raise TypeError
        except (ValueError, AttributeError, TypeError):
            raise Stop(f'{file} is not JSON of the form {{"aliases": {{"NAME": "secret"}}}}.') from None
        aliases.update({alias: _raw(source) for alias, source in more.items()})
    for alias in sorted(aliases):
        if not NAME.fullmatch(alias):
            raise Stop(f"alias '{alias}': not usable as an environment variable name (upper case, digits and _).")
    return project, tf_dir, tf_mode, names_from, aliases


def token(root: Path) -> str:
    """BWS_ACCESS_TOKEN, else its line in .env, with or without quotes or "export"; "" without either."""
    found = os.environ.get("BWS_ACCESS_TOKEN", "")
    if not found and (root / ".env").is_file():
        for line in (root / ".env").read_text(encoding="utf-8").splitlines():
            if match := TOKEN_LINE.match(line):
                found = re.sub("[\"'\r]", "", match["value"])
                break
    return found


def bws(env: dict[str, str], failed: str, *args: str) -> list[dict]:
    """What bws lists, as JSON. Its own messages go to stderr, as they are."""
    done = subprocess.run(["bws", *args, "--output", "json"], env=env, stdout=subprocess.PIPE, text=True,
                          check=False)
    if done.returncode != 0:
        raise Stop(failed)
    try:
        listed = json.loads(done.stdout)
    except ValueError:
        raise Stop(f"{failed} (it printed something other than JSON)") from None
    if not isinstance(listed, list):
        raise Stop(f"{failed} (it printed something other than a list)")
    return listed


def revision(secret: dict) -> int:
    """A secret's last change, in seconds since 1970, as jq's fromdate reads it."""
    when = re.sub(r"\.[0-9]+Z$", "Z", str(secret.get("revisionDate")))
    try:
        return int(dt.datetime.strptime(when, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC).timestamp())
    except ValueError:
        raise Stop(f"secret '{secret.get('key')}': bws gave a revision date pubsec can't read: {when}") from None


def bitwarden_projects(env: dict[str, str]) -> list[dict]:
    return bws(env, "bws could not list projects with this access token.", "project", "list")


def visible(projects: list[dict], project: str) -> dict | None:
    """The project, by name or id, among those a token sees. A token without access to a project
    lists no secrets rather than failing, so this comes first."""
    return next((p for p in projects if project in (p.get("id"), p.get("name")) and p.get("id")), None)


def from_bitwarden(root: Path) -> tuple[dict[str, str], list[dict]]:
    """The command's environment, and the configured project's secrets, as bws lists them, with
    those `also` names from its project. The environment is the one bws ran with, but for a token
    typed for this run."""
    if shutil.which("bws") is None:
        raise Stop(BWS_MISSING)
    project, also = settings(root)[0], also_settings(root)
    # PUBRULES_SECRETS_PROJECT says the command runs with the project's secrets,
    # so a check such as pubdeploy's can tell an absent one from none read.
    kept = token(root)
    given = kept or typed(project, f"No access token: set BWS_ACCESS_TOKEN, put BWS_ACCESS_TOKEN=... in {root / '.env'}, "
                                   "or run this at a terminal, which asks for one.")
    env = {**os.environ, "BWS_ACCESS_TOKEN": given, "PUBRULES_SECRETS_PROJECT": project}
    # What was typed is for this run's reads: the command gets the token only where one is kept.
    shown = env if kept else {k: v for k, v in env.items() if k != "BWS_ACCESS_TOKEN"}
    projects = bitwarden_projects(env)
    found = visible(projects, project)
    if not found:
        sees = ", ".join(str(p.get("name")) for p in projects)
        raise Stop(f"This access token's machine account can't see the project {project}.\n"
                   f"It sees: {sees}.\n"
                   "Give the machine account read access to that project in Bitwarden Secrets Manager.")
    secrets = bws(env, f"bws could not list the secrets of project {project}.", "secret", "list", str(found["id"]))
    if also is None:
        return shown, secrets
    other, wanted = also
    if (there := visible(projects, other)) is not None and there["id"] == found["id"]:
        raise Stop(f"{CONFIG}: also names {other}, the project ./with-secrets already reads.")
    more = named(env, projects, other, wanted)
    both = sorted({s["key"] for s in more} & {str(s.get("key")) for s in secrets})
    if both:
        which = ", ".join(both) if sys.stderr.isatty() else _count(len(both))
        print(f"In both {project} and {other}: {which}. {other}'s are used.", file=sys.stderr)
    taken = {s["key"] for s in more}
    return shown, [*(s for s in secrets if s.get("key") not in taken), *more]


def also_settings(root: Path) -> tuple[str, list[str]] | None:
    """The block's `also`: another project, and the names taken from it; None when it has none."""
    given = _block(root).get("also")
    if given is None:
        return None
    shape = f'{CONFIG}: also is {{"project": "...", "names": ["..."]}}'
    if not isinstance(given, dict) or set(given) != {"project", "names"}:
        raise Stop(shape)
    project, names = given["project"], given["names"]
    if not isinstance(project, str) or not project or not isinstance(names, list) or not names \
            or not all(isinstance(n, str) and n for n in names):
        raise Stop(shape)
    if len(set(names)) != len(names):
        raise Stop(f"{CONFIG}: also names one value twice.")
    return project, names


def named(env: dict[str, str], projects: list[dict], project: str, names: list[str]) -> list[dict]:
    """The named secrets of another project, and no other's value: their ids come from the
    identifiers alone (bitwarden.py), and each is then read by its id. With the token in use
    where it sees that project, or else with one typed for this run, which nothing keeps and
    the command never gets."""
    from . import bitwarden  # noqa: PLC0415
    found = visible(projects, project)
    if found is None:
        env = {**env, "BWS_ACCESS_TOKEN": typed(project, f"the token in use can't see the project {project}, which "
                                                          f"also in {CONFIG} names, and there is no terminal to ask for one "
                                                          "that can.")}
        found = visible(bitwarden_projects(env), project)
        if found is None:
            raise Stop(f"That token's machine account can't see the project {project}, which also in {CONFIG} names.")
    if (why := bitwarden.ensure()) is not None:
        raise Stop(why)
    try:
        ids = bitwarden.names(env["BWS_ACCESS_TOKEN"], str(found.get("organizationId")), str(found["id"]))
    except bitwarden.WriteFailed as error:
        raise Stop(f"Bitwarden refused to list {project}: {error}") from None
    if missing := [n for n in names if n not in ids]:
        raise Stop(f"not in {project}: {', '.join(missing)}, which also in {CONFIG} names.")
    if twice := [n for n in names if len(ids[n]) > 1]:
        raise Stop(f"more than one secret of {project} is named {', '.join(twice)}.")
    return [secret(env, project, n, ids[n][0]) for n in names]


def secret(env: dict[str, str], project: str, name: str, key: str) -> dict:
    """One secret, by its id, as `bws secret list` gives one."""
    failed = f"bws could not read {name} of project {project}."
    done = subprocess.run(["bws", "secret", "get", key, "--output", "json"], env=env, stdout=subprocess.PIPE,
                          text=True, check=False)
    try:
        got = json.loads(done.stdout) if done.returncode == 0 else None
    except ValueError:
        got = None
    if not isinstance(got, dict) or got.get("key") != name:
        raise Stop(failed)
    return got


def typed(project: str, otherwise: str) -> str:
    """A token for this run, typed at the terminal and not echoed; `otherwise` says why there is
    none, where there is no terminal to ask."""
    from .github_app import ask_hidden  # noqa: PLC0415
    try:
        os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))
    except OSError:
        raise Stop(otherwise) from None
    given = ask_hidden(f"Bitwarden access token that may read {project} (hidden, and not kept): ").strip()
    if not given:
        raise Stop(f"no token was given for the project {project}.")
    return given


def ci_settings(root: Path) -> tuple[str, list[str]] | None:
    """The block's ci_values: the environment and the names; None when it has none."""
    settings(root)  # the block's own problems first
    given = _block(root).get("ci_values")
    if given is None:
        return None
    shape = f'{CONFIG}: ci_values is {{"environment": "...", "names": ["..."]}}'
    if not isinstance(given, dict) or set(given) != {"environment", "names"}:
        raise Stop(shape)
    environment, names = given["environment"], given["names"]
    if not isinstance(environment, str) or not environment or not isinstance(names, list) or not names \
            or not all(isinstance(n, str) and n for n in names):
        raise Stop(shape)
    if len(set(names)) != len(names):
        raise Stop(f"{CONFIG}: ci_values names one value twice.")
    return environment, names


def from_values(root: Path, given: str) -> tuple[dict[str, str], list[dict]]:
    """The environment without PUBSEC_VALUES or a Bitwarden token, and the values ci_values names,
    as PUBSEC_VALUES holds them. No PUBRULES_SECRETS_PROJECT: they are not the whole project."""
    wanted = ci_settings(root)
    if wanted is None:
        raise Stop(f"{VALUES} is set, and {CONFIG} has no ci_values to say which values it holds.")
    try:
        held = {s["key"]: s for s in json.loads(given) if s["value"]}
    except (ValueError, TypeError, KeyError):
        raise Stop(f"{VALUES} is not what pubsec ci-values sends: send it again.") from None
    missing = [n for n in wanted[1] if n not in held]
    if missing:
        raise Stop(f"{VALUES} lacks {', '.join(missing)}, which {CONFIG} names: run ./pubsec ci-values on a laptop.")
    env = {k: v for k, v in os.environ.items() if k not in (VALUES, "BWS_ACCESS_TOKEN", "PUBRULES_SECRETS_PROJECT")}
    return env, [held[n] for n in wanted[1]]


def environment(root: Path) -> dict[str, str]:
    """The command's environment: this one and the secrets, from Bitwarden with the token, or,
    where PUBSEC_VALUES is set (pubsec ci-values), from it alone."""
    _, tf_dir, tf_mode, names_from, aliases = settings(root)
    given = os.environ.get(VALUES, "")
    source = VALUES if given else "Bitwarden"
    env, secrets = from_values(root, given) if given else from_bitwarden(root)

    declared: set[str] = set()
    if tf_mode == "declared":
        for tf in sorted((root / (tf_dir or ".")).glob("*.tf")):
            declared.update(m[1] for line in tf.read_text(encoding="utf-8").splitlines()
                            if (m := VARIABLE.fullmatch(line)))

    names: list[str] = []
    skipped: list[str] = []
    for secret in secrets:
        key, value = _raw(secret.get("key")), _raw(secret.get("value"))
        name = key.translate(UPPER)
        if not value or not NAME.fullmatch(name):
            skipped.append(key)
            continue
        if name.lower() in declared:
            name = f"TF_VAR_{name.lower()}"
        env[name] = value
        names.append(name)

    for alias in sorted(aliases):
        value = next((_raw(s.get("value")) for s in secrets if s.get("key") == aliases[alias]
                      and s.get("value") not in (None, False)), "")
        if not value:
            print(f"alias {alias}: no secret '{aliases[alias]}' in {source}", file=sys.stderr)
            continue
        env[alias] = value
        names.append(alias)

    if tf_mode == "map":
        wanted = [m[1] for line in (root / names_from).read_text(encoding="utf-8").splitlines()
                  if (m := LISTED.fullmatch(line))]
        chosen = [s for s in secrets if s.get("key") in wanted and s.get("value") != ""]
        values = {s["key"]: s.get("value") for s in chosen}
        revisions = {s["key"]: revision(s) for s in chosen}
        env["TF_VAR_secret_values"] = json.dumps(values, ensure_ascii=False, separators=(",", ":"))
        env["TF_VAR_secret_revisions"] = json.dumps(revisions, ensure_ascii=False, separators=(",", ":"))
        found = ", ".join(sorted(revisions))
        missing = ", ".join(name for name in wanted if name not in revisions)
        print(f"To Terraform as TF_VAR_secret_values: {found or 'none'}"
              + (f"; not in {source}: {missing}" if missing else ""), file=sys.stderr)

    # A CI log can be public, and the project holds other repositories'
    # secrets too, so their names are printed only to a person at a terminal.
    if sys.stderr.isatty():
        for key in skipped:
            print(f"skipping secret '{key}': empty, or not usable as an environment variable name", file=sys.stderr)
        print(f"From {source}: {' '.join(names) or 'none'}", file=sys.stderr)
    else:
        if skipped:
            print(f"skipping {_count(len(skipped))}: empty, or not usable as an environment variable name", file=sys.stderr)
        print(f"From {source}: {_count(len(names))} (names shown only at a terminal)", file=sys.stderr)
    return env


def _count(n: int) -> str:
    return f"{n} secret" if n == 1 else f"{n} secrets"


def main(argv: list[str], root: Path | None = None) -> int:
    # Everything after -- is the command, given to it as it is.
    before, command = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    cwd = None
    if before[:1] == ["run"] and len(before) == 3 and before[1] == "--cwd":
        cwd = before[2]
    elif before != ["run"] or not command:
        print(USAGE, file=sys.stderr)
        return 2
    root = root or Path.cwd()
    try:
        env = environment(root)
    except Stop as stop:
        print(stop, file=sys.stderr)
        return 1
    # Every name was checked where it was read; checked again where it becomes the command's.
    env = {k: v for k, v in env.items() if ENV_NAME.fullmatch(k)}
    if cwd is not None:
        try:
            os.chdir(cwd)
        except OSError as error:
            print(f"pubsec run: --cwd {cwd}: {error.strerror}", file=sys.stderr)
            return 1
    try:
        os.execvpe(command[0], command, env)
    except FileNotFoundError:
        print(f"pubsec run: {command[0]}: not found", file=sys.stderr)
        return 127
    except PermissionError:
        print(f"pubsec run: {command[0]}: permission denied", file=sys.stderr)
        return 126
