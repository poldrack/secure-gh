import base64
import json
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from audit.models import RepoTarget
from audit.runner import run_audit_batch


SCRIPT = Path(__file__).resolve().parents[1] / "audit_gh.py"
GIT = shutil.which("git")


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "repos"
    root.mkdir()
    return root


def git(cwd: Path, *args):
    return subprocess.run(
        [GIT, *map(str, args)], cwd=cwd, check=True, capture_output=True, text=True,
    )


def make_repo(root: Path, name: str, remote_url: str | None = "https://github.com/owner/app.git") -> Path:
    repo = root / name
    repo.mkdir()
    git(repo, "init", "-b", "main")
    if remote_url:
        git(repo, "remote", "add", "origin", remote_url)
    return repo


def commit_file(repo: Path, rel_path: str, content: str):
    target = repo / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    git(repo, "add", rel_path)
    git(repo, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "add")


@pytest.fixture
def fake_gh_env(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "git").symlink_to(GIT)
    gh = bin_dir / "gh"
    gh.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "responses = json.loads(os.environ['GH_RESPONSES'])\n"
        "endpoint = sys.argv[-1]\n"
        "with open(os.environ['CALL_LOG'], 'a') as log:\n"
        "    log.write(endpoint + '\\n')\n"
        "entry = responses.get(endpoint, {'code': 0, 'stdout': '[]', 'stderr': ''})\n"
        "if entry.get('stdout'):\n"
        "    print(entry['stdout'])\n"
        "if entry.get('stderr'):\n"
        "    print(entry['stderr'], file=sys.stderr)\n"
        "sys.exit(entry.get('code', 0))\n"
    )
    gh.chmod(0o755)
    return {
        "PATH": str(bin_dir),
        "CALL_LOG": str(tmp_path / "calls.log"),
        "GH_RESPONSES": json.dumps({}),
    }


def run_audit(cwd: Path, env: dict, *args: str):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=cwd, env=env, capture_output=True, text=True,
    )


def test_clean_audit(workspace, fake_gh_env):
    repo = make_repo(workspace, "clean", "https://github.com/alice/clean.git")
    commit_file(repo, "vite.config.js", "export default {}\n")
    commit_file(repo, "package.json", '{"name": "clean"}\n')
    fake_gh_env["GH_RESPONSES"] = json.dumps({
        "repos/alice/clean/activity?activity_type=force_push": {"stdout": "[]"},
        "repos/alice/clean/collaborators": {
            "stdout": json.dumps([{"login": "alice", "role_name": "admin", "permissions": {"admin": True, "push": True}}]),
        },
    })
    res = run_audit(workspace, fake_gh_env)
    assert res.returncode == 0, res.stderr
    report = json.loads((workspace / "secure-gh-audit-report.json").read_text())
    assert len(report) == 1
    assert report[0]["status"] == "ok"
    assert report[0]["slug"] == "alice/clean"
    assert "0 flagged; 0 errors" in res.stdout


def test_flagged_audit_prints_urls_and_exits_one(workspace, fake_gh_env):
    repo = make_repo(workspace, "compromised", "https://github.com/alice/compromised.git")
    commit_file(repo, "next.config.js", "x" * 1005 + "\n")
    commit_file(repo, "package.json", '{"scripts": {"postinstall": "node init"}}\n')
    fake_gh_env["GH_RESPONSES"] = json.dumps({
        "repos/alice/compromised/activity?activity_type=force_push": {
            "stdout": json.dumps([{"timestamp": "2026-12-20T00:00:00Z", "actor": {"login": "eve"}, "ref": "refs/heads/main", "before": "a", "after": "b"}]),
        },
        "repos/alice/compromised/collaborators": {
            "stdout": json.dumps([{"login": "bob", "role_name": "write", "permissions": {"push": True}}]),
        },
    })
    res = run_audit(workspace, fake_gh_env)
    assert res.returncode == 1
    assert "https://github.com/alice/compromised/activity?activity_type=force_push" in res.stdout
    assert "https://github.com/alice/compromised/settings/access" in res.stdout
    assert "next.config.js" in res.stdout
    assert "package.json" in res.stdout
    assert "bob" in res.stdout
    report = json.loads((workspace / "secure-gh-audit-report.json").read_text())
    assert report[0]["status"] == "flagged"


def test_partial_api_error_preserves_findings(workspace, fake_gh_env):
    repo = make_repo(workspace, "partial", "https://github.com/org/partial.git")
    commit_file(repo, "app.config.js", "x" * 1005 + "\n")
    fake_gh_env["GH_RESPONSES"] = json.dumps({
        "repos/org/partial/activity?activity_type=force_push": {"stdout": "[]"},
        "repos/org/partial/collaborators": {"code": 1, "stderr": "HTTP 403 Forbidden"},
    })
    res = run_audit(workspace, fake_gh_env)
    assert res.returncode == 1
    row = json.loads((workspace / "secure-gh-audit-report.json").read_text())[0]
    assert row["status"] == "error"
    assert row["checks"]["push_collaborators"]["status"] == "error"
    assert len(row["checks"]["long_config_lines"]["findings"]) == 1
    assert row["checks"]["force_pushes"]["status"] == "ok"


def test_secure_report_autoload_and_override(workspace, fake_gh_env):
    ok_repo = make_repo(workspace, "a-ok", "https://github.com/alice/ok.git")
    bad_repo = make_repo(workspace, "b-bad", "https://github.com/alice/bad.git")
    (workspace / "secure-gh-report.json").write_text(json.dumps([
        {"repository": str(ok_repo.resolve()), "returncode": 0, "status": "ok"},
        {"repository": str(bad_repo.resolve()), "returncode": 1, "status": "failed", "stage": "secure"},
    ]))

    res = run_audit(workspace, fake_gh_env)
    assert res.returncode == 0, res.stderr
    calls = Path(fake_gh_env["CALL_LOG"]).read_text()
    assert "alice/ok" in calls
    assert "alice/bad" not in calls

    Path(fake_gh_env["CALL_LOG"]).unlink()
    res2 = run_audit(workspace, fake_gh_env, "--no-secure-report")
    assert res2.returncode == 0, res2.stderr
    assert "alice/bad" in Path(fake_gh_env["CALL_LOG"]).read_text()


def test_invalid_report_or_args_exit_two(workspace, fake_gh_env):
    make_repo(workspace, "repo")
    (workspace / "secure-gh-report.json").write_text("{bad json")
    res = run_audit(workspace, fake_gh_env)
    assert res.returncode == 2
    assert not Path(fake_gh_env["CALL_LOG"]).exists()

    res_missing = run_audit(workspace, fake_gh_env, "--secure-report", str(workspace / "missing.json"))
    assert res_missing.returncode == 2

    res_bad_out = run_audit(
        workspace, fake_gh_env, "--no-secure-report", "--report", str(workspace / "nope" / "out.json"),
    )
    assert res_bad_out.returncode == 2
    assert not Path(fake_gh_env["CALL_LOG"]).exists()


def test_runner_supports_remote_only_target(tmp_path):
    source = SimpleNamespace(
        discover=lambda: [RepoTarget(owner="org", name="remote-only", local_path=None)],
    )
    scanner = SimpleNamespace(
        scan=lambda target, timeout: {
            "branches_scanned": 2,
            "long_config_lines": {"status": "ok", "findings": [], "error": None},
            "package_json_node_init": {"status": "ok", "findings": [], "error": None},
        },
    )
    client = SimpleNamespace(
        check_force_pushes=lambda owner, name, timeout, cwd=None: {
            "status": "ok",
            "url": f"https://github.com/{owner}/{name}/activity?activity_type=force_push",
            "events": [],
            "error": None,
        },
        check_push_collaborators=lambda owner, name, timeout, cwd=None: {
            "status": "ok",
            "access_url": f"https://github.com/{owner}/{name}/settings/access",
            "collaborators": [],
            "flagged_collaborators": [],
            "error": None,
        },
    )

    report = tmp_path / "out.json"
    code = run_audit_batch(source, scanner, client, report, timeout=10)
    assert code == 0
    rows = json.loads(report.read_text())
    assert rows[0]["repository"] == "org/remote-only"
    assert rows[0]["status"] == "ok"


def test_unreadable_directory_preserves_existing_report(tmp_path, fake_gh_env):
    unreadable = tmp_path / "locked"
    unreadable.mkdir()
    report = tmp_path / "existing-report.json"
    report.write_text('[{"sentinel": true}]\n')
    unreadable.chmod(0o000)
    try:
        res = run_audit(
            tmp_path, fake_gh_env, str(unreadable), "--no-secure-report", "--report", str(report),
        )
    finally:
        unreadable.chmod(0o755)
    assert res.returncode == 2
    assert report.read_text() == '[{"sentinel": true}]\n'


def test_refuses_to_overwrite_loaded_secure_report(workspace, fake_gh_env):
    repo = make_repo(workspace, "app")
    secure_report = workspace / "secure-gh-report.json"
    original = json.dumps([{"repository": str(repo.resolve()), "returncode": 0, "status": "ok"}])
    secure_report.write_text(original)
    res = run_audit(workspace, fake_gh_env, "--report", str(secure_report))
    assert res.returncode == 2
    assert secure_report.read_text() == original
    assert not Path(fake_gh_env["CALL_LOG"]).exists()


def test_user_mode_audits_remote_repos_without_local_clones(workspace, fake_gh_env):
    bad_cfg = base64.b64encode(("x" * 1005 + "\n").encode("utf-8")).decode("ascii")
    bad_pkg = base64.b64encode(b'{"scripts": {"postinstall": "node init"}}\n').decode("ascii")
    fake_gh_env["GH_RESPONSES"] = json.dumps({
        "user/repos?affiliation=owner&per_page=100": {
            "stdout": json.dumps([
                {"name": "bad", "owner": {"login": "alice"}, "archived": False, "fork": False},
                {"name": "forked", "owner": {"login": "alice"}, "archived": False, "fork": True},
            ]),
        },
        "repos/alice/bad/branches?per_page=100": {
            "stdout": json.dumps([{"name": "main", "commit": {"sha": "c1"}}]),
        },
        "repos/alice/bad/git/trees/c1?recursive=1": {
            "stdout": json.dumps({
                "truncated": False,
                "tree": [
                    {"path": "vite.config.js", "type": "blob", "sha": "b1"},
                    {"path": "package.json", "type": "blob", "sha": "b2"},
                ],
            }),
        },
        "repos/alice/bad/git/blobs/b1": {"stdout": json.dumps({"encoding": "base64", "content": bad_cfg})},
        "repos/alice/bad/git/blobs/b2": {"stdout": json.dumps({"encoding": "base64", "content": bad_pkg})},
        "repos/alice/bad/activity?activity_type=force_push": {
            "stdout": json.dumps([{"timestamp": "2026-12-20T00:00:00Z", "actor": {"login": "eve"}, "ref": "refs/heads/main", "before": "a", "after": "b"}]),
        },
        "repos/alice/bad/collaborators": {
            "stdout": json.dumps([{"login": "bob", "role_name": "write", "permissions": {"push": True}}]),
        },
    })
    res = run_audit(workspace, fake_gh_env, "--user")
    assert res.returncode == 1
    assert "vite.config.js" in res.stdout
    assert "package.json" in res.stdout
    assert "bob" in res.stdout
    report = json.loads((workspace / "secure-gh-audit-report.json").read_text())
    by_repo = {row["repository"]: row for row in report}
    assert by_repo["alice/bad"]["status"] == "flagged"
    assert by_repo["alice/forked"]["status"] == "skipped"
    assert by_repo["alice/forked"]["reason"] == "Fork repository"


def test_user_mode_reuses_secure_report_and_rejects_dir_conflict(workspace, fake_gh_env):
    (workspace / "secure-gh-report.json").write_text(json.dumps([
        {"repository": "alice/failed-repo", "returncode": 1, "status": "failed", "stage": "secure"},
    ]))
    fake_gh_env["GH_RESPONSES"] = json.dumps({
        "user": {"stdout": json.dumps({"login": "alice"})},
        "user/repos?affiliation=owner&per_page=100": {
            "stdout": json.dumps([
                {"name": "failed-repo", "owner": {"login": "alice"}, "archived": False, "fork": False},
            ]),
        },
    })
    res = run_audit(workspace, fake_gh_env, "--user", "alice")
    assert res.returncode == 0, res.stderr
    report = json.loads((workspace / "secure-gh-audit-report.json").read_text())
    assert report[0]["status"] == "skipped"
    assert "secure-gh report" in report[0]["reason"]

    conflict = run_audit(workspace, fake_gh_env, str(workspace), "--user", "alice")
    assert conflict.returncode == 2


def test_user_mode_discovery_error_preserves_existing_report(workspace, fake_gh_env):
    report = workspace / "existing.json"
    report.write_text('[{"keep": true}]\n')
    fake_gh_env["GH_RESPONSES"] = json.dumps({
        "user/repos?affiliation=owner&per_page=100": {"code": 1, "stderr": "HTTP 401 Unauthorized"},
    })
    res = run_audit(workspace, fake_gh_env, "--user", "--report", str(report))
    assert res.returncode == 2
    assert "401" in res.stderr
    assert report.read_text() == '[{"keep": true}]\n'


def test_audit_cli_rejects_invalid_user_flags(workspace, fake_gh_env):
    assert run_audit(workspace, fake_gh_env, "--include-forks").returncode == 2
    assert run_audit(workspace, fake_gh_env, "--include-archived").returncode == 2
    assert run_audit(workspace, fake_gh_env, "--user", "").returncode == 2
    assert run_audit(workspace, fake_gh_env, "--user", "..").returncode == 2
    assert run_audit(workspace, fake_gh_env, "--org", "..").returncode == 2
    assert run_audit(workspace, fake_gh_env, "--user", "alice", "--org", "acme").returncode == 2
    assert run_audit(workspace, fake_gh_env, str(workspace), "--org", "acme").returncode == 2


def test_org_mode_audits_org_repos(workspace, fake_gh_env):
    fake_gh_env["GH_RESPONSES"] = json.dumps({
        "orgs/acme/repos?per_page=100": {
            "stdout": json.dumps([
                {"name": "private-svc", "owner": {"login": "acme"}, "archived": False, "fork": False},
                {"name": "old-svc", "owner": {"login": "acme"}, "archived": True, "fork": False},
            ]),
        },
        "repos/acme/private-svc/branches?per_page=100": {"stdout": "[]"},
        "repos/acme/private-svc/activity?activity_type=force_push": {"stdout": "[]"},
        "repos/acme/private-svc/collaborators": {"stdout": "[]"},
    })
    res = run_audit(workspace, fake_gh_env, "--org", "acme")
    assert res.returncode == 0, res.stderr
    report = json.loads((workspace / "secure-gh-audit-report.json").read_text())
    by_repo = {row["repository"]: row for row in report}
    assert by_repo["acme/private-svc"]["status"] == "ok"
    assert by_repo["acme/old-svc"]["status"] == "skipped"
    assert by_repo["acme/old-svc"]["reason"] == "Archived repository"
