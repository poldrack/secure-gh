import json
from pathlib import Path
import subprocess
import sys

import pytest

from repo_utils import (
    extract_github_remote,
    is_github_url,
    load_report,
    parse_github_slug,
    valid_report_row,
)


@pytest.mark.parametrize("url, expected", [
    ("https://github.com/owner/repo.git", ("owner", "repo")),
    ("https://github.com/owner/repo", ("owner", "repo")),
    ("https://github.com/owner/repo/", ("owner", "repo")),
    ("https://GitHub.com/Owner/my-git.git", ("Owner", "my-git")),
    ("http://github.com/owner/toolkit.git", ("owner", "toolkit")),
    ("ssh://git@github.com/owner/repo.git", ("owner", "repo")),
    ("git://github.com/owner/repo.git", ("owner", "repo")),
    ("git@github.com:owner/repo.git", ("owner", "repo")),
    ("git@GitHub.com:owner/widget", ("owner", "widget")),
    ("github.com:owner/repo.git", ("owner", "repo")),
])
def test_parse_github_slug_valid(url, expected):
    assert parse_github_slug(url) == expected
    assert is_github_url(url) is True


@pytest.mark.parametrize("url", [
    "git@bitbucket.org:team/repo.git",
    "https://gitlab.com/team/repo.git",
    "https://github.com.example.org/team/repo.git",
    "/tmp/github.com/repo.git",
    "https://github.com/only-owner",
    "https://github.com/owner/repo/extra",
    "git@github.com:only-owner",
    "ftp://github.com/owner/repo.git",
])
def test_parse_github_slug_invalid(url):
    assert parse_github_slug(url) is None
    assert is_github_url(url) is False


def test_extract_github_remote_prefers_origin():
    output = (
        "upstream\thttps://github.com/org/upstream.git (fetch)\n"
        "upstream\thttps://github.com/org/upstream.git (push)\n"
        "origin\tgit@github.com:me/fork.git (fetch)\n"
        "origin\tgit@github.com:me/fork.git (push)\n"
    )
    assert extract_github_remote(output) == ("origin", "me", "fork")


def test_extract_github_remote_falls_back_to_first_fetch_remote():
    output = (
        "bitbucket\tgit@bitbucket.org:me/repo.git (fetch)\n"
        "gh\thttps://github.com/me/repo.git (push)\n"
        "upstream\thttps://github.com/org/repo.git (fetch)\n"
    )
    assert extract_github_remote(output) == ("upstream", "org", "repo")


def test_extract_github_remote_returns_none_when_absent():
    assert extract_github_remote("") is None
    assert extract_github_remote("origin\thttps://gitlab.com/a/b.git (fetch)\n") is None


def test_capture_command_decodes_utf8_in_c_locale(tmp_path):
    code = (
        "import pathlib, sys\n"
        "from repo_utils import capture_command\n"
        "rc, out, err, timed_out = capture_command(\n"
        "    pathlib.Path('.'),\n"
        "    [sys.executable, '-c', 'import sys; sys.stdout.buffer.write(b\"caf\\\\xc3\\\\xa9 \\\\xe4\\\\xb8\\\\xad\\\\xe6\\\\x96\\\\x87\")'],\n"
        "    10,\n"
        ")\n"
        "assert rc == 0 and not timed_out\n"
        "assert out == 'caf\\u00e9 \\u4e2d\\u6587', repr(out)\n"
    )
    env = {"LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
    res = subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr


def test_load_report_accepts_remote_repo_slugs(tmp_path):
    assert valid_report_row({"repository": "alice/app", "returncode": 0, "status": "ok"}) is True
    assert valid_report_row({"repository": "alice/app\n", "returncode": 0, "status": "ok"}) is False
    assert valid_report_row({"repository": "-alice/app", "returncode": 0, "status": "ok"}) is False
    assert valid_report_row({"repository": "relative/path/too/deep", "returncode": 0, "status": "ok"}) is False
    assert valid_report_row({"repository": "just-one-word", "returncode": 0, "status": "ok"}) is False
    assert parse_github_slug("https://github.com/org/repo?x=1") is None

    report = tmp_path / "secure-gh-report.json"
    rows = [
        {"repository": "alice/app", "returncode": 0, "status": "ok"},
        {"repository": str(tmp_path / "local"), "returncode": 0, "status": "ok"},
    ]
    report.write_text(json.dumps(rows))
    loaded = load_report(report)
    assert "alice/app" in loaded
    assert str((tmp_path / "local").resolve()) in loaded
