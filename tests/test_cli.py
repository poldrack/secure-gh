import base64
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "secure_gh.py"
GIT = shutil.which("git")


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "repos"
    root.mkdir()
    return root


@pytest.fixture
def fake_gh(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "git").symlink_to(GIT)
    command = bin_dir / "gh"
    command.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys\n"
        "with open(os.environ['CALL_LOG'], 'a') as log:\n"
        "    log.write(json.dumps([str(pathlib.Path.cwd()), sys.argv[1:]]) + '\\n')\n"
        "print('command output')\n"
        "if pathlib.Path.cwd().name == 'a-fails':\n"
        "    print('permission denied', file=sys.stderr)\n"
        "    sys.exit(7)\n"
    )
    command.chmod(0o755)
    return {"PATH": str(bin_dir), "CALL_LOG": str(tmp_path / "calls")}


def git(*args):
    return subprocess.run([GIT, *map(str, args)], check=True, capture_output=True, text=True)


def make_repo(root, name, worktree=False, remote=True):
    repo = root / name
    if worktree:
        source = root.parent / f"{name}-source"
        git("init", source)
        git("-C", source, "-c", "user.name=Test", "-c", "user.email=test@example.com",
            "commit", "--allow-empty", "-m", "Initial commit")
        git("-C", source, "worktree", "add", "-b", "test-worktree", repo)
    else:
        git("init", repo)
    if remote:
        git("-C", repo, "remote", "add", "upstream", "https://github.com/test/repo.git")
    return repo


def run_cli(root, env, *args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=root, env=env, capture_output=True, text=True,
    )


def read_report(root):
    return json.loads((root / "secure-gh-report.json").read_text())


def test_runs_children_and_continues_after_failure(workspace, fake_gh):
    failing = make_repo(workspace, "a-fails")
    success = make_repo(workspace, "b repo", worktree=True)
    nested = workspace / "ordinary"
    nested.mkdir()
    make_repo(nested, "nested-repo")
    result = run_cli(workspace, fake_gh)
    assert result.returncode == 1, result.stderr
    calls = [json.loads(line) for line in Path(fake_gh["CALL_LOG"]).read_text().splitlines()]
    assert calls == [[str(failing), ["secure", "--yes"]], [str(success), ["secure", "--yes"]]]
    report = read_report(workspace)
    assert [row["returncode"] for row in report] == [7, 0]
    assert report[0]["repository"] == str(failing)
    assert "permission denied" in report[0]["stderr"]
    assert "command output" in report[1]["stdout"]
    assert "1 failed" in result.stdout


def test_success_with_explicit_directory_and_report(workspace, fake_gh, tmp_path):
    make_repo(workspace, "repo")
    report_path = tmp_path / "result.json"
    result = run_cli(tmp_path, fake_gh, str(workspace), "--report", str(report_path))
    assert result.returncode == 0, result.stderr
    assert json.loads(report_path.read_text())[0]["returncode"] == 0


def test_empty_directory(workspace, fake_gh):
    result = run_cli(workspace, fake_gh)
    assert result.returncode == 0, result.stderr
    assert read_report(workspace) == []
    assert not Path(fake_gh["CALL_LOG"]).exists()


def test_missing_gh_records_errors(workspace, fake_gh):
    make_repo(workspace, "one")
    make_repo(workspace, "two")
    (Path(fake_gh["PATH"]) / "gh").unlink()
    result = run_cli(workspace, fake_gh)
    assert result.returncode == 1, result.stderr
    report = read_report(workspace)
    assert len(report) == 2
    assert all(row["returncode"] is None and row["stderr"] for row in report)


def test_invalid_directory(workspace, fake_gh):
    result = run_cli(workspace, fake_gh, str(workspace / "missing"))
    assert result.returncode == 2
    assert "not a directory" in result.stderr.lower()


def test_invalid_report_path_prevents_execution(workspace, fake_gh):
    make_repo(workspace, "repo")
    result = run_cli(workspace, fake_gh, "--report", str(workspace / "missing" / "report.json"))
    assert result.returncode == 2
    assert "report" in result.stderr.lower()
    assert not Path(fake_gh["CALL_LOG"]).exists()


def test_skips_no_remote_and_continues(workspace, fake_gh):
    skipped = make_repo(workspace, "a-local", remote=False)
    runnable = make_repo(workspace, "b-remote")
    result = run_cli(workspace, fake_gh)
    assert result.returncode == 0, result.stderr
    calls = [json.loads(line) for line in Path(fake_gh["CALL_LOG"]).read_text().splitlines()]
    assert calls == [[str(runnable), ["secure", "--yes"]]]
    report = read_report(workspace)
    assert report[0]["repository"] == str(skipped)
    assert report[0]["status"] == "skipped"
    assert report[0]["reason"] == "No remotes configured"
    assert report[0]["returncode"] is None
    assert "1 skipped" in result.stdout
    assert "0 failed" in result.stdout


def test_remote_check_failure_is_reported_and_continues(workspace, fake_gh):
    broken = workspace / "a-broken"
    broken.mkdir()
    (broken / ".git").write_text("gitdir: /nonexistent/secure-gh-test\n")
    runnable = make_repo(workspace, "b-remote")
    result = run_cli(workspace, fake_gh)
    assert result.returncode == 1, result.stderr
    calls = [json.loads(line) for line in Path(fake_gh["CALL_LOG"]).read_text().splitlines()]
    assert calls == [[str(runnable), ["secure", "--yes"]]]
    report = read_report(workspace)
    assert report[0]["status"] == "failed"
    assert report[0]["stage"] == "remote-check"
    assert report[0]["returncode"] != 0
    assert report[0]["stderr"]


@pytest.mark.parametrize("url", [
    "git@bitbucket.org:russpoldrack/selftracking.git",
    "https://gitlab.com/team/repo.git",
    "https://github.com.example.org/team/repo.git",
    "/tmp/github.com/repo.git",
])
def test_skips_non_github_remote(workspace, fake_gh, url):
    repo = make_repo(workspace, "repo")
    git("-C", repo, "remote", "set-url", "upstream", url)
    result = run_cli(workspace, fake_gh)
    assert result.returncode == 0, result.stderr
    assert not Path(fake_gh["CALL_LOG"]).exists()
    assert read_report(workspace)[0]["reason"] == "No github.com remotes configured"


@pytest.mark.parametrize("url", [
    "git@github.com:team/repo.git", "ssh://git@github.com/team/repo.git",
    "https://github.com/team/repo.git",
])
def test_accepts_github_remote_alongside_bitbucket(workspace, fake_gh, url):
    repo = make_repo(workspace, "repo")
    git("-C", repo, "remote", "set-url", "upstream", "git@bitbucket.org:team/repo.git")
    git("-C", repo, "remote", "add", "github", url)
    result = run_cli(workspace, fake_gh)
    assert result.returncode == 0, result.stderr
    assert Path(fake_gh["CALL_LOG"]).exists()


def test_timeout_preserves_output_and_continues(workspace, fake_gh):
    make_repo(workspace, "a-hangs")
    make_repo(workspace, "b-works")
    command = Path(fake_gh["PATH"]) / "gh"
    command.write_text(
        f"#!{sys.executable}\n"
        "import pathlib, subprocess, sys, time\n"
        "print('started', flush=True)\n"
        "print('diagnostic', file=sys.stderr, flush=True)\n"
        "if pathlib.Path.cwd().name == 'a-hangs':\n"
        "    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(3)'])\n"
        "    time.sleep(3)\n"
    )
    # Prime macOS first-exec scanning on the newly written script before the 0.5s timeout check.
    subprocess.run([str(command)], cwd=workspace, check=True, capture_output=True)
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--timeout", "0.5"],
        cwd=workspace, env=fake_gh, capture_output=True, text=True, timeout=2.5,
    )
    assert result.returncode == 1, result.stderr
    report = read_report(workspace)
    assert report[0]["status"] == "failed"
    assert report[0]["reason"] == "Timed out after 0.5 seconds"
    assert "started" in report[0]["stdout"]
    assert "diagnostic" in report[0]["stderr"]
    assert report[1]["status"] == "ok"


@pytest.mark.parametrize("timeout", ["0", "-1", "nan", "inf"])
def test_rejects_invalid_timeout(workspace, fake_gh, timeout):
    result = run_cli(workspace, fake_gh, "--timeout", timeout)
    assert result.returncode == 2
    assert "positive finite" in result.stderr


def test_resume_skips_completed_retries_failed_and_runs_new(workspace, fake_gh):
    failing = make_repo(workspace, "a-fails")
    make_repo(workspace, "b-ok")
    make_repo(workspace, "c-local", remote=False)
    assert run_cli(workspace, fake_gh).returncode == 1
    old_report = read_report(workspace)
    # Even if a skipped repository later gets a remote, resume preserves its result.
    git("-C", workspace / "c-local", "remote", "add", "origin", "https://github.com/test/repo")
    new_repo = make_repo(workspace, "d-new")
    Path(fake_gh["CALL_LOG"]).unlink()
    result = run_cli(workspace, fake_gh, "--skip-processed")
    assert result.returncode == 1, result.stderr
    calls = [json.loads(line) for line in Path(fake_gh["CALL_LOG"]).read_text().splitlines()]
    assert calls == [[str(failing), ["secure", "--yes"]], [str(new_repo), ["secure", "--yes"]]]
    report = read_report(workspace)
    assert len(report) == 4
    assert report[1:3] == old_report[1:3]
    assert "Already processed" in result.stdout


def test_resume_without_report_runs_normally(workspace, fake_gh):
    make_repo(workspace, "repo")
    result = run_cli(workspace, fake_gh, "--skip-processed")
    assert result.returncode == 0, result.stderr
    assert read_report(workspace)[0]["status"] == "ok"
    assert Path(fake_gh["CALL_LOG"]).exists()


def test_without_resume_runs_completed_repositories_again(workspace, fake_gh):
    make_repo(workspace, "repo")
    assert run_cli(workspace, fake_gh).returncode == 0
    assert run_cli(workspace, fake_gh).returncode == 0
    assert len(Path(fake_gh["CALL_LOG"]).read_text().splitlines()) == 2


@pytest.mark.parametrize("content", ["{", "{}", "[null]", '[{"repository": 1}]'])
def test_resume_rejects_invalid_report_without_overwriting(workspace, fake_gh, content):
    make_repo(workspace, "repo")
    report = workspace / "secure-gh-report.json"
    report.write_text(content)
    result = run_cli(workspace, fake_gh, "--skip-processed")
    assert result.returncode == 2
    assert "Cannot load report" in result.stderr
    assert report.read_text() == content
    assert not Path(fake_gh["CALL_LOG"]).exists()


def test_resume_legacy_report_and_custom_path(workspace, fake_gh):
    repo = make_repo(workspace, "repo")
    legacy = [{"repository": str(repo), "returncode": 0, "stdout": "old", "stderr": ""}]
    report = workspace / "custom.json"
    report.write_text(json.dumps(legacy))
    result = run_cli(workspace, fake_gh, "--skip-processed", "--report", str(report))
    assert result.returncode == 0, result.stderr
    assert not Path(fake_gh["CALL_LOG"]).exists()
    assert json.loads(report.read_text()) == legacy


def test_resume_preserves_history_before_running_new_commands(workspace, fake_gh):
    make_repo(workspace, "z-done")
    assert run_cli(workspace, fake_gh).returncode == 0
    old_report = read_report(workspace)
    new_repo = make_repo(workspace, "a-new")
    command = Path(fake_gh["PATH"]) / "gh"
    command.write_text(
        f"#!{sys.executable}\n"
        "from pathlib import Path\n"
        "print((Path.cwd().parent / 'secure-gh-report.json').read_text())\n"
    )
    result = run_cli(workspace, fake_gh, "--skip-processed")
    assert result.returncode == 0, result.stderr
    report = {row["repository"]: row for row in read_report(workspace)}
    assert json.loads(report[str(new_repo)]["stdout"]) == old_report


@pytest.fixture
def fake_remote_gh(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "git").symlink_to(GIT)
    gh = bin_dir / "gh"
    gh.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "with open(os.environ['CALL_LOG'], 'a') as log:\n"
        "    log.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "if sys.argv[1:2] == ['api']:\n"
        "    responses = json.loads(os.environ['GH_API'])\n"
        "    entry = responses.get(sys.argv[-1], {'code': 0, 'stdout': '[]', 'stderr': ''})\n"
        "    if entry.get('stdout'):\n"
        "        print(entry['stdout'])\n"
        "    if entry.get('stderr'):\n"
        "        print(entry['stderr'], file=sys.stderr)\n"
        "    sys.exit(entry.get('code', 0))\n"
        "if sys.argv[1:2] == ['secure'] and '--repo' in sys.argv:\n"
        "    repo = sys.argv[sys.argv.index('--repo') + 1]\n"
        "    print(f'secured {repo}')\n"
        "    if repo.endswith('/fails'):\n"
        "        print('denied', file=sys.stderr)\n"
        "        sys.exit(1)\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    gh.chmod(0o755)
    return {
        "PATH": str(bin_dir),
        "CALL_LOG": str(tmp_path / "calls.log"),
        "GH_API": json.dumps({}),
    }


def test_user_mode_secures_remote_repos(workspace, fake_remote_gh):
    fake_remote_gh["GH_API"] = json.dumps({
        "user/repos?affiliation=owner&per_page=100": {
            "stdout": json.dumps([
                {"name": "fails", "owner": {"login": "alice"}, "archived": False, "fork": False},
                {"name": "good", "owner": {"login": "alice"}, "archived": False, "fork": False},
                {"name": "forked", "owner": {"login": "alice"}, "archived": False, "fork": True},
                {"name": "old", "owner": {"login": "alice"}, "archived": True, "fork": False},
            ]),
        },
    })
    res = run_cli(workspace, fake_remote_gh, "--user")
    assert res.returncode == 1
    calls = [json.loads(line) for line in Path(fake_remote_gh["CALL_LOG"]).read_text().splitlines()]
    secure_calls = [c for c in calls if c[0] == "secure"]
    assert secure_calls == [
        ["secure", "--repo", "alice/fails", "--yes"],
        ["secure", "--repo", "alice/good", "--yes"],
    ]
    report = {row["repository"]: row for row in read_report(workspace)}
    assert report["alice/fails"]["status"] == "failed"
    assert report["alice/good"]["status"] == "ok"
    assert report["alice/forked"]["status"] == "skipped"
    assert report["alice/forked"]["reason"] == "Fork repository"
    assert report["alice/old"]["status"] == "skipped"
    assert report["alice/old"]["reason"] == "Archived repository"


def test_user_mode_resume_skips_completed_slugs(workspace, fake_remote_gh):
    (workspace / "secure-gh-report.json").write_text(json.dumps([
        {"repository": "alice/done", "returncode": 0, "status": "ok", "stdout": "old", "stderr": ""},
    ]))
    fake_remote_gh["GH_API"] = json.dumps({
        "user/repos?affiliation=owner&per_page=100": {
            "stdout": json.dumps([
                {"name": "done", "owner": {"login": "alice"}, "archived": False, "fork": False},
                {"name": "fresh", "owner": {"login": "alice"}, "archived": False, "fork": False},
            ]),
        },
    })
    res = run_cli(workspace, fake_remote_gh, "--user", "--skip-processed")
    assert res.returncode == 0, res.stderr
    calls = [json.loads(line) for line in Path(fake_remote_gh["CALL_LOG"]).read_text().splitlines()]
    secure_calls = [c for c in calls if c[0] == "secure"]
    assert secure_calls == [["secure", "--repo", "alice/fresh", "--yes"]]
    report = {row["repository"]: row for row in read_report(workspace)}
    assert report["alice/done"]["stdout"] == "old"
    assert report["alice/fresh"]["status"] == "ok"


def test_user_mode_with_audit_runs_both(workspace, fake_remote_gh):
    bad_cfg = base64.b64encode(("x" * 1005 + "\n").encode("utf-8")).decode("ascii")
    fake_remote_gh["GH_API"] = json.dumps({
        "user/repos?affiliation=owner&per_page=100": {
            "stdout": json.dumps([
                {"name": "app", "owner": {"login": "alice"}, "archived": False, "fork": False},
            ]),
        },
        "repos/alice/app/branches?per_page=100": {
            "stdout": json.dumps([{"name": "main", "commit": {"sha": "c1"}}]),
        },
        "repos/alice/app/git/trees/c1?recursive=1": {
            "stdout": json.dumps({
                "truncated": False,
                "tree": [{"path": "vite.config.js", "type": "blob", "sha": "b1"}],
            }),
        },
        "repos/alice/app/git/blobs/b1": {
            "stdout": json.dumps({"encoding": "base64", "content": bad_cfg}),
        },
        "repos/alice/app/activity?activity_type=force_push": {"stdout": "[]"},
        "repos/alice/app/collaborators": {
            "stdout": json.dumps([{"login": "bob", "role_name": "write", "permissions": {"push": True}}]),
        },
    })
    res = run_cli(workspace, fake_remote_gh, "--user", "--audit")
    assert res.returncode == 1
    secure_report = read_report(workspace)
    assert secure_report[0]["repository"] == "alice/app"
    assert secure_report[0]["status"] == "ok"
    audit_report = json.loads((workspace / "secure-gh-audit-report.json").read_text())
    assert audit_report[0]["repository"] == "alice/app"
    assert audit_report[0]["status"] == "flagged"
    assert "vite.config.js" in res.stdout
    assert "bob" in res.stdout


def test_user_mode_conflicts_and_api_error_preserves_report(workspace, fake_remote_gh):
    conflict = run_cli(workspace, fake_remote_gh, str(workspace), "--user", "alice")
    assert conflict.returncode == 2

    existing = workspace / "secure-gh-report.json"
    existing.write_text('[{"repository": "alice/old", "returncode": 0, "status": "ok"}]\n')
    fake_remote_gh["GH_API"] = json.dumps({
        "user/repos?affiliation=owner&per_page=100": {"code": 1, "stderr": "HTTP 401 Unauthorized"},
    })
    res = run_cli(workspace, fake_remote_gh, "--user")
    assert res.returncode == 2
    assert "401" in res.stderr
    assert "alice/old" in existing.read_text()

    assert run_cli(workspace, fake_remote_gh, "--include-forks").returncode == 2
    assert run_cli(workspace, fake_remote_gh, "--user", "").returncode == 2
    assert run_cli(workspace, fake_remote_gh, "--user", "..").returncode == 2


def test_user_mode_resume_matches_slug_case_insensitively_and_avoids_duplicate_list(
    workspace, fake_remote_gh,
):
    (workspace / "secure-gh-report.json").write_text(json.dumps([
        {"repository": "alice/App", "returncode": 0, "status": "ok", "stdout": "old", "stderr": ""},
    ]))
    fake_remote_gh["GH_API"] = json.dumps({
        "user/repos?affiliation=owner&per_page=100": {
            "stdout": json.dumps([
                {"name": "app", "owner": {"login": "Alice"}, "archived": False, "fork": False},
            ]),
        },
        "repos/Alice/app/branches?per_page=100": {"stdout": "[]"},
        "repos/Alice/app/activity?activity_type=force_push": {"stdout": "[]"},
        "repos/Alice/app/collaborators": {"stdout": "[]"},
    })
    res = run_cli(workspace, fake_remote_gh, "--user", "--skip-processed", "--audit")
    assert res.returncode == 0, res.stderr
    calls = [json.loads(line) for line in Path(fake_remote_gh["CALL_LOG"]).read_text().splitlines()]
    assert not any(c[0] == "secure" for c in calls)
    # user/repos should only be queried ONCE across both secure and --audit!
    list_calls = [c for c in calls if c[-1] == "user/repos?affiliation=owner&per_page=100"]
    assert len(list_calls) == 1


def test_org_mode_with_features_and_dry_run(workspace, fake_remote_gh):
    fake_remote_gh["GH_API"] = json.dumps({
        "orgs/acme/repos?per_page=100": {
            "stdout": json.dumps([
                {"name": "app", "owner": {"login": "acme"}, "archived": False, "fork": False},
                {"name": "old", "owner": {"login": "acme"}, "archived": True, "fork": False},
            ]),
        },
        "repos/acme/app/branches?per_page=100": {"stdout": "[]"},
        "repos/acme/app/activity?activity_type=force_push": {"stdout": "[]"},
        "repos/acme/app/collaborators": {"stdout": "[]"},
    })
    res = run_cli(
        workspace, fake_remote_gh,
        "--org", "acme",
        "--features", "vr,ss,dep",
        "--features", "code-scanning,ss",
        "--dry-run",
        "--audit",
    )
    assert res.returncode == 0, res.stderr
    calls = [json.loads(line) for line in Path(fake_remote_gh["CALL_LOG"]).read_text().splitlines()]
    secure_calls = [c for c in calls if c[0] == "secure"]
    assert secure_calls == [[
        "secure", "--repo", "acme/app", "--yes", "--dry-run",
        "vulnerability-reporting", "secret-scanning", "dependabot", "code-scanning",
    ]]
    list_calls = [c for c in calls if c[-1] == "orgs/acme/repos?per_page=100"]
    assert len(list_calls) == 1
    report = {row["repository"]: row for row in read_report(workspace)}
    assert report["acme/app"]["status"] == "ok"
    assert report["acme/old"]["status"] == "skipped"


def test_local_mode_forwards_features_and_dry_run(workspace, fake_gh):
    repo = make_repo(workspace, "app")
    res = run_cli(workspace, fake_gh, "--features", "bp,dep", "--dry-run", str(workspace))
    assert res.returncode == 0, res.stderr
    calls = [json.loads(line) for line in Path(fake_gh["CALL_LOG"]).read_text().splitlines()]
    assert calls == [[str(repo), ["secure", "--yes", "--dry-run", "branch-protection", "dependabot"]]]


def test_org_and_features_validation_errors(workspace, fake_remote_gh):
    assert run_cli(workspace, fake_remote_gh, "--user", "alice", "--org", "acme").returncode == 2
    assert run_cli(workspace, fake_remote_gh, str(workspace), "--org", "acme").returncode == 2
    assert run_cli(workspace, fake_remote_gh, "--org", "..").returncode == 2
    assert run_cli(workspace, fake_remote_gh, "--features", "unknown-feature").returncode == 2
    assert run_cli(workspace, fake_remote_gh, "--features", "bp,").returncode == 2
