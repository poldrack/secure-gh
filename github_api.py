"""Shared GitHub CLI (`gh api`) helpers and user repository discovery."""

import json
from pathlib import Path
import re
from urllib.parse import quote

from repo_utils import capture_command

_LOGIN_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")


def validate_github_login(login: str) -> str:
    if not isinstance(login, str) or not _LOGIN_RE.match(login) or login in {".", ".."}:
        raise ValueError(f"Invalid GitHub user login: {login!r}")
    return login


def parse_paginated_json_array(stdout: str) -> list[dict]:
    """Parse one or more concatenated JSON arrays from `gh api --paginate`."""
    decoder = json.JSONDecoder()
    items: list[dict] = []
    idx = 0
    length = len(stdout)
    while idx < length:
        while idx < length and stdout[idx].isspace():
            idx += 1
        if idx >= length:
            break
        try:
            chunk, idx = decoder.raw_decode(stdout, idx)
        except json.JSONDecodeError as error:
            raise ValueError(f"Invalid JSON from gh api: {error}") from error
        if not isinstance(chunk, list):
            raise ValueError("Expected JSON array from gh api")
        items.extend(chunk)
    return items


def _invoke_gh_api(args: list[str], timeout: float, cwd: Path | None) -> str:
    work_dir = cwd if cwd is not None else Path.cwd()
    try:
        code, stdout, stderr, timed_out = capture_command(
            work_dir, ["gh", "api", *args], timeout,
        )
    except OSError as error:
        raise RuntimeError(str(error)) from error
    if timed_out:
        raise RuntimeError(f"gh api timed out after {timeout:g} seconds")
    if code != 0:
        detail = stderr.strip() or stdout.strip() or f"exit code {code}"
        raise RuntimeError(detail)
    return stdout


def run_gh_api(endpoint: str, timeout: float, cwd: Path | None = None) -> list[dict]:
    stdout = _invoke_gh_api(["--paginate", endpoint], timeout, cwd)
    try:
        return parse_paginated_json_array(stdout)
    except ValueError as error:
        raise RuntimeError(str(error)) from error


def run_gh_api_object(endpoint: str, timeout: float, cwd: Path | None = None) -> dict:
    stdout = _invoke_gh_api([endpoint], timeout, cwd)
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"Invalid JSON from gh api: {error}") from error
    if not isinstance(parsed, dict):
        raise RuntimeError("Expected JSON object from gh api")
    return parsed


def _authenticated_login(timeout: float) -> str | None:
    profile = run_gh_api_object("user", timeout)
    login = profile.get("login")
    return login if isinstance(login, str) and login else None


def _normalize_repo(entry: dict, include_forks: bool, include_archived: bool) -> dict | None:
    owner_info = entry.get("owner")
    owner = owner_info.get("login") if isinstance(owner_info, dict) else None
    name = entry.get("name")
    if not isinstance(owner, str) or not isinstance(name, str) or not owner or not name:
        return None
    archived = bool(entry.get("archived"))
    fork = bool(entry.get("fork"))
    if archived and not include_archived:
        skip_reason = "Archived repository"
    elif fork and not include_forks:
        skip_reason = "Fork repository"
    else:
        skip_reason = None
    return {
        "owner": owner,
        "name": name,
        "slug": f"{owner}/{name}",
        "archived": archived,
        "fork": fork,
        "skip_reason": skip_reason,
    }


def _normalize_repos(
    raw_repos: list[dict], include_forks: bool, include_archived: bool,
) -> list[dict]:
    normalized = [
        repo
        for entry in raw_repos
        if isinstance(entry, dict)
        and (repo := _normalize_repo(entry, include_forks, include_archived)) is not None
    ]
    return sorted(normalized, key=lambda r: r["slug"].lower())


def list_user_repos(
    user: str | None,
    timeout: float,
    include_forks: bool = False,
    include_archived: bool = False,
) -> list[dict]:
    """List repositories owned by the authenticated user or a named GitHub user."""
    if user is None:
        endpoint = "user/repos?affiliation=owner&per_page=100"
    else:
        validated = validate_github_login(user)
        auth_login = _authenticated_login(timeout)
        if auth_login and auth_login.lower() == validated.lower():
            endpoint = "user/repos?affiliation=owner&per_page=100"
        else:
            endpoint = f"users/{quote(validated, safe='')}/repos?type=owner&per_page=100"

    return _normalize_repos(run_gh_api(endpoint, timeout), include_forks, include_archived)


def list_org_repos(
    org: str,
    timeout: float,
    include_forks: bool = False,
    include_archived: bool = False,
) -> list[dict]:
    """List repositories belonging to a GitHub organization (including private repos you can access)."""
    validated = validate_github_login(org)
    endpoint = f"orgs/{quote(validated, safe='')}/repos?per_page=100"
    return _normalize_repos(run_gh_api(endpoint, timeout), include_forks, include_archived)
