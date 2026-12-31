"""Repository target discovery sources for audit_gh."""

from pathlib import Path

from audit.models import RepoTarget
from github_api import list_org_repos, list_user_repos
from repo_utils import (
    extract_github_remote,
    remote_skip_reason,
    repositories,
    result_status,
    run_command,
)


def _secure_report_skip_reason(entry: dict) -> str | None:
    status = result_status(entry)
    if status not in {"skipped", "failed"}:
        return None
    detail_parts = [f"status={status}"]
    if entry.get("stage"):
        detail_parts.append(f"stage={entry['stage']}")
    if entry.get("reason"):
        detail_parts.append(entry["reason"])
    return f"Skipped per secure-gh report ({', '.join(detail_parts)})"


class LocalFolderSource:
    """Discover immediate child Git repositories in a local directory."""

    def __init__(
        self,
        directory: Path,
        timeout: float,
        secure_history: dict[str, dict] | None = None,
    ) -> None:
        self.directory = directory
        self.timeout = timeout
        self.secure_history = secure_history or {}

    def _discover_repo(self, repo: Path) -> RepoTarget:
        previous = self.secure_history.get(str(repo.resolve()))
        if previous is not None:
            reason = _secure_report_skip_reason(previous)
            if reason is not None:
                return RepoTarget(local_path=repo, skip_reason=reason)

        remote_check = run_command(repo, ["git", "remote", "-v"], "remote-check", self.timeout)
        if remote_check["status"] == "failed":
            error_msg = remote_check.get("reason") or remote_check["stderr"].strip() or "git remote -v failed"
            return RepoTarget(local_path=repo, discovery_error=error_msg)

        remote = extract_github_remote(remote_check["stdout"])
        if remote is None:
            return RepoTarget(local_path=repo, skip_reason=remote_skip_reason(remote_check["stdout"]))

        remote_name, owner, name = remote
        return RepoTarget(owner=owner, name=name, local_path=repo, remote_name=remote_name)

    def discover(self) -> list[RepoTarget]:
        return [self._discover_repo(repo) for repo in repositories(self.directory)]


class _GitHubRemoteSource:
    """Shared target-conversion logic for remote GitHub repository sources."""

    def __init__(
        self,
        timeout: float,
        include_forks: bool = False,
        include_archived: bool = False,
        secure_history: dict[str, dict] | None = None,
    ) -> None:
        self.timeout = timeout
        self.include_forks = include_forks
        self.include_archived = include_archived
        self.secure_history = secure_history or {}
        self._history_by_lower = {k.lower(): v for k, v in self.secure_history.items()}

    def _to_target(self, repo: dict) -> RepoTarget:
        owner = repo["owner"]
        name = repo["name"]
        slug = repo["slug"]
        if repo["skip_reason"] is not None:
            return RepoTarget(owner=owner, name=name, local_path=None, skip_reason=repo["skip_reason"])
        previous = self.secure_history.get(slug)
        if previous is None:
            previous = self._history_by_lower.get(slug.lower())
        if previous is not None:
            reason = _secure_report_skip_reason(previous)
            if reason is not None:
                return RepoTarget(owner=owner, name=name, local_path=None, skip_reason=reason)
        return RepoTarget(owner=owner, name=name, local_path=None)

    def targets_from_repos(self, repos: list[dict]) -> list[RepoTarget]:
        return [self._to_target(repo) for repo in repos]


class GitHubUserSource(_GitHubRemoteSource):
    """Discover GitHub repositories owned by a user via `gh api`."""

    def __init__(
        self,
        user: str | None,
        timeout: float,
        include_forks: bool = False,
        include_archived: bool = False,
        secure_history: dict[str, dict] | None = None,
    ) -> None:
        super().__init__(
            timeout,
            include_forks=include_forks,
            include_archived=include_archived,
            secure_history=secure_history,
        )
        self.user = user

    def discover(self) -> list[RepoTarget]:
        repos = list_user_repos(
            self.user,
            self.timeout,
            include_forks=self.include_forks,
            include_archived=self.include_archived,
        )
        return self.targets_from_repos(repos)


class GitHubOrgSource(_GitHubRemoteSource):
    """Discover GitHub repositories belonging to an organization via `gh api`."""

    def __init__(
        self,
        org: str,
        timeout: float,
        include_forks: bool = False,
        include_archived: bool = False,
        secure_history: dict[str, dict] | None = None,
    ) -> None:
        super().__init__(
            timeout,
            include_forks=include_forks,
            include_archived=include_archived,
            secure_history=secure_history,
        )
        self.org = org

    def discover(self) -> list[RepoTarget]:
        repos = list_org_repos(
            self.org,
            self.timeout,
            include_forks=self.include_forks,
            include_archived=self.include_archived,
        )
        return self.targets_from_repos(repos)
