from pathlib import Path
import shutil
import subprocess
import sys

from audit.models import RepoTarget
from audit.sources import GitHubOrgSource, GitHubUserSource, LocalFolderSource


GIT = shutil.which("git")


def git(*args):
    return subprocess.run([GIT, *map(str, args)], check=True, capture_output=True, text=True)


def init_repo(root: Path, name: str, remote_url: str | None = "https://github.com/org/app.git") -> Path:
    repo = root / name
    git("init", repo)
    if remote_url:
        git("-C", repo, "remote", "add", "origin", remote_url)
    return repo


def test_repo_target_properties(tmp_path):
    local = RepoTarget(owner="org", name="app", local_path=tmp_path / "app", remote_name="origin")
    assert local.slug == "org/app"
    assert local.url == "https://github.com/org/app"
    assert local.identifier == str(tmp_path / "app")

    remote_only = RepoTarget(owner="org", name="app")
    assert remote_only.identifier == "org/app"


def test_local_source_discovers_github_and_skips_others(tmp_path):
    good = init_repo(tmp_path, "a-good", "git@github.com:alice/demo.git")
    no_remote = init_repo(tmp_path, "b-local", remote_url=None)
    gitlab = init_repo(tmp_path, "c-gitlab", "https://gitlab.com/alice/demo.git")
    broken = tmp_path / "d-broken"
    broken.mkdir()
    (broken / ".git").write_text("gitdir: /nonexistent/path\n")

    targets = LocalFolderSource(tmp_path, timeout=10).discover()
    assert [t.local_path for t in targets] == [good, no_remote, gitlab, broken]
    assert targets[0].slug == "alice/demo"
    assert targets[0].remote_name == "origin"
    assert targets[0].skip_reason is None
    assert targets[1].skip_reason == "No remotes configured"
    assert targets[2].skip_reason == "No github.com remotes configured"
    assert targets[3].discovery_error is not None


def test_local_source_skips_failed_and_skipped_from_secure_report(tmp_path):
    ok_repo = init_repo(tmp_path, "a-ok", "https://github.com/alice/ok.git")
    skipped_repo = init_repo(tmp_path, "b-was-skipped", "https://github.com/alice/now-gh.git")
    failed_repo = init_repo(tmp_path, "c-failed", "https://github.com/alice/failed.git")
    unseen_repo = init_repo(tmp_path, "d-new", "https://github.com/alice/new.git")

    history = {
        str(ok_repo.resolve()): {"repository": str(ok_repo.resolve()), "returncode": 0, "status": "ok"},
        str(skipped_repo.resolve()): {
            "repository": str(skipped_repo.resolve()),
            "returncode": None,
            "status": "skipped",
            "reason": "No remotes configured",
        },
        str(failed_repo.resolve()): {
            "repository": str(failed_repo.resolve()),
            "returncode": 1,
            "status": "failed",
            "stage": "secure",
        },
    }

    targets = LocalFolderSource(tmp_path, timeout=10, secure_history=history).discover()
    by_name = {t.local_path.name: t for t in targets}

    assert by_name["a-ok"].slug == "alice/ok"
    assert by_name["a-ok"].skip_reason is None
    assert by_name["b-was-skipped"].skip_reason is not None
    assert "secure-gh report" in by_name["b-was-skipped"].skip_reason
    assert "No remotes configured" in by_name["b-was-skipped"].skip_reason
    assert by_name["c-failed"].skip_reason is not None
    assert "secure-gh report" in by_name["c-failed"].skip_reason
    assert "failed" in by_name["c-failed"].skip_reason
    assert by_name["d-new"].slug == "alice/new"
    assert by_name["d-new"].skip_reason is None


def test_github_user_source_filters_and_uses_secure_report(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(
        f"#!{sys.executable}\n"
        "import json\n"
        "print(json.dumps([\n"
        "  {'name': 'ok-repo', 'owner': {'login': 'alice'}, 'archived': False, 'fork': False},\n"
        "  {'name': 'bad-repo', 'owner': {'login': 'alice'}, 'archived': False, 'fork': False},\n"
        "  {'name': 'forked', 'owner': {'login': 'alice'}, 'archived': False, 'fork': True},\n"
        "  {'name': 'old', 'owner': {'login': 'alice'}, 'archived': True, 'fork': False},\n"
        "]))\n"
    )
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))

    history = {
        "alice/ok-repo": {"repository": "alice/ok-repo", "returncode": 0, "status": "ok"},
        "alice/bad-repo": {"repository": "alice/bad-repo", "returncode": 1, "status": "failed", "stage": "secure"},
    }
    targets = GitHubUserSource(None, timeout=10, secure_history=history).discover()
    by_slug = {t.slug: t for t in targets}
    assert by_slug["alice/ok-repo"].local_path is None
    assert by_slug["alice/ok-repo"].skip_reason is None
    assert "secure-gh report" in by_slug["alice/bad-repo"].skip_reason
    assert by_slug["alice/forked"].skip_reason == "Fork repository"
    assert by_slug["alice/old"].skip_reason == "Archived repository"


def test_github_org_source_discovers_org_repos(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "assert sys.argv[-1] == 'orgs/acme/repos?per_page=100'\n"
        "print(json.dumps([\n"
        "  {'name': 'app', 'owner': {'login': 'acme'}, 'archived': False, 'fork': False},\n"
        "  {'name': 'legacy', 'owner': {'login': 'acme'}, 'archived': True, 'fork': False},\n"
        "]))\n"
    )
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))

    targets = GitHubOrgSource("acme", timeout=10).discover()
    by_slug = {t.slug: t for t in targets}
    assert by_slug["acme/app"].skip_reason is None
    assert by_slug["acme/legacy"].skip_reason == "Archived repository"
