from pathlib import Path
import sys

import pytest

from github_api import list_org_repos, list_user_repos, parse_paginated_json_array, run_gh_api_object


@pytest.fixture
def fake_gh(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "gh"
    monkeypatch.setenv("PATH", str(bin_dir))
    return script


def write_fake_gh(script: Path, body: str):
    script.write_text(f"#!{sys.executable}\n{body}\n")
    script.chmod(0o755)


def test_parse_paginated_json_array_concatenated():
    assert parse_paginated_json_array('[{"a": 1}][{"b": 2}]') == [{"a": 1}, {"b": 2}]
    with pytest.raises(ValueError):
        parse_paginated_json_array('{"not": "array"}')


def test_run_gh_api_object_parses_dict(fake_gh):
    write_fake_gh(fake_gh, "import json; print(json.dumps({'login': 'alice'}))")
    assert run_gh_api_object("user", timeout=10) == {"login": "alice"}


def test_list_user_repos_authenticated_user_and_filters(fake_gh):
    write_fake_gh(
        fake_gh,
        "import json, sys\n"
        "endpoint = sys.argv[-1]\n"
        "assert endpoint == 'user/repos?affiliation=owner&per_page=100', endpoint\n"
        "repos = [\n"
        "  {'name': 'z-app', 'owner': {'login': 'alice'}, 'full_name': 'alice/z-app', 'archived': False, 'fork': False},\n"
        "  {'name': 'a-fork', 'owner': {'login': 'alice'}, 'full_name': 'alice/a-fork', 'archived': False, 'fork': True},\n"
        "  {'name': 'm-old', 'owner': {'login': 'alice'}, 'full_name': 'alice/m-old', 'archived': True, 'fork': False},\n"
        "]\n"
        "print(json.dumps(repos))\n",
    )
    repos = list_user_repos(None, timeout=10)
    assert [r["slug"] for r in repos] == ["alice/a-fork", "alice/m-old", "alice/z-app"]
    assert repos[0]["skip_reason"] == "Fork repository"
    assert repos[1]["skip_reason"] == "Archived repository"
    assert repos[2]["skip_reason"] is None

    all_included = list_user_repos(None, timeout=10, include_forks=True, include_archived=True)
    assert [r["skip_reason"] for r in all_included] == [None, None, None]


def test_list_user_repos_uses_authenticated_endpoint_for_self_login(fake_gh):
    write_fake_gh(
        fake_gh,
        "import json, sys\n"
        "endpoint = sys.argv[-1]\n"
        "if endpoint == 'user':\n"
        "    print(json.dumps({'login': 'Alice'}))\n"
        "elif endpoint == 'user/repos?affiliation=owner&per_page=100':\n"
        "    print(json.dumps([{'name': 'priv', 'owner': {'login': 'Alice'}, 'full_name': 'Alice/priv', 'archived': False, 'fork': False}]))\n"
        "else:\n"
        "    raise AssertionError(f'unexpected endpoint: {endpoint}')\n",
    )
    repos = list_user_repos("alice", timeout=10)
    assert len(repos) == 1
    assert repos[0]["slug"] == "Alice/priv"


def test_list_user_repos_uses_public_endpoint_for_other_user(fake_gh):
    write_fake_gh(
        fake_gh,
        "import json, sys\n"
        "endpoint = sys.argv[-1]\n"
        "if endpoint == 'user':\n"
        "    print(json.dumps({'login': 'alice'}))\n"
        "elif endpoint == 'users/bob/repos?type=owner&per_page=100':\n"
        "    print(json.dumps([{'name': 'pub', 'owner': {'login': 'bob'}, 'full_name': 'bob/pub', 'archived': False, 'fork': False}]))\n"
        "else:\n"
        "    raise AssertionError(f'unexpected endpoint: {endpoint}')\n",
    )
    repos = list_user_repos("bob", timeout=10)
    assert len(repos) == 1
    assert repos[0]["slug"] == "bob/pub"


def test_list_user_repos_propagates_auth_error_and_rejects_bad_user(fake_gh):
    write_fake_gh(fake_gh, "import sys; print('HTTP 500', file=sys.stderr); sys.exit(1)")
    with pytest.raises(RuntimeError, match="500"):
        list_user_repos("alice", timeout=10)

    with pytest.raises(ValueError):
        list_user_repos("..", timeout=10)
    with pytest.raises(ValueError):
        list_user_repos("   ", timeout=10)


def test_list_org_repos_queries_org_endpoint_and_filters(fake_gh):
    write_fake_gh(
        fake_gh,
        "import json, sys\n"
        "endpoint = sys.argv[-1]\n"
        "assert endpoint == 'orgs/my-org/repos?per_page=100', endpoint\n"
        "repos = [\n"
        "  {'name': 'private-app', 'owner': {'login': 'my-org'}, 'archived': False, 'fork': False},\n"
        "  {'name': 'forked-app', 'owner': {'login': 'my-org'}, 'archived': False, 'fork': True},\n"
        "  {'name': 'old-app', 'owner': {'login': 'my-org'}, 'archived': True, 'fork': False},\n"
        "]\n"
        "print(json.dumps(repos))\n",
    )
    repos = list_org_repos("my-org", timeout=10)
    assert [r["slug"] for r in repos] == ["my-org/forked-app", "my-org/old-app", "my-org/private-app"]
    assert repos[0]["skip_reason"] == "Fork repository"
    assert repos[1]["skip_reason"] == "Archived repository"
    assert repos[2]["skip_reason"] is None

    included = list_org_repos("my-org", timeout=10, include_forks=True, include_archived=True)
    assert [r["skip_reason"] for r in included] == [None, None, None]

    with pytest.raises(ValueError):
        list_org_repos("..", timeout=10)
