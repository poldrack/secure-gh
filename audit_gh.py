"""Audit GitHub repositories (local folder, GitHub user, or GitHub org) for compromise indicators and push access."""

import argparse
import math
from pathlib import Path
import sys

from audit.git_scan import LocalGitScanner
from audit.github_checks import GitHubAuditClient
from audit.models import RepoTarget
from audit.remote_scan import GitHubApiScanner
from audit.runner import run_audit_batch
from audit.sources import GitHubOrgSource, GitHubUserSource, LocalFolderSource
from github_api import validate_github_login
from repo_utils import load_report, repositories

_AUTH_USER = object()


class _StaticTargetSource:
    def __init__(self, targets: list[RepoTarget]) -> None:
        self._targets = targets

    def discover(self) -> list[RepoTarget]:
        return self._targets


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=None)
    parser.add_argument(
        "--user", nargs="?", const=_AUTH_USER, default=None, metavar="LOGIN",
        help="Audit all GitHub repos owned by LOGIN (or the authenticated gh user if omitted)",
    )
    parser.add_argument(
        "--org", default=None, metavar="ORG",
        help="Audit all GitHub repos belonging to organization ORG (including accessible private repos)",
    )
    parser.add_argument(
        "--include-forks", action="store_true",
        help="Include forked repositories when using --user or --org",
    )
    parser.add_argument(
        "--include-archived", action="store_true",
        help="Include archived repositories when using --user or --org",
    )
    parser.add_argument(
        "--report", type=Path, default=Path("secure-gh-audit-report.json"),
        help="JSON audit report path (default: secure-gh-audit-report.json)",
    )
    parser.add_argument(
        "--secure-report", type=Path, default=None,
        help="Path to secure-gh-report.json to skip failed/skipped repos",
    )
    parser.add_argument(
        "--no-secure-report", action="store_true",
        help="Do not load secure-gh-report.json even if present",
    )
    parser.add_argument(
        "--timeout", type=float, default=120,
        help="Maximum seconds per command (default: 120)",
    )
    args = parser.parse_args(argv)
    is_remote = args.user is not None or args.org is not None
    if args.user is not None and args.org is not None:
        parser.error("Cannot specify both --user and --org")
    if is_remote and args.directory is not None:
        parser.error("Cannot specify both a directory and --user/--org")
    if not is_remote and (args.include_forks or args.include_archived):
        parser.error("--include-forks and --include-archived require --user or --org")
    if args.user is not None and args.user is not _AUTH_USER:
        try:
            args.user = validate_github_login(args.user)
        except ValueError as error:
            parser.error(str(error))
    if args.org is not None:
        try:
            args.org = validate_github_login(args.org)
        except ValueError as error:
            parser.error(str(error))
    if args.secure_report is not None and args.no_secure_report:
        parser.error("--secure-report cannot be combined with --no-secure-report")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a positive finite number")
    if not is_remote:
        args.directory = (args.directory or Path.cwd()).resolve()
        if not args.directory.is_dir():
            parser.error(f"Not a directory: {args.directory}")
    return args


def _resolve_secure_report_path(
    base_dir: Path, secure_report: Path | None, no_secure_report: bool,
) -> Path | None:
    if no_secure_report:
        return None
    if secure_report is not None:
        if not secure_report.exists():
            raise FileNotFoundError(f"Secure report not found: {secure_report}")
        return secure_report
    default_report = base_dir / "secure-gh-report.json"
    return default_report if default_report.exists() else None


def load_secure_history(
    directory: Path, secure_report: Path | None, no_secure_report: bool,
) -> dict[str, dict]:
    path = _resolve_secure_report_path(directory, secure_report, no_secure_report)
    return load_report(path) if path is not None else {}


def audit_remote_repos(
    repos: list[dict], secure_history: dict[str, dict], report: Path, timeout: float,
) -> int:
    source = GitHubUserSource(None, timeout, secure_history=secure_history)
    targets = source.targets_from_repos(repos)
    return run_audit_batch(
        _StaticTargetSource(targets), GitHubApiScanner(), GitHubAuditClient(), report, timeout,
    )


def audit_local_directory(
    directory: Path, secure_history: dict[str, dict], report: Path, timeout: float,
) -> int:
    source = LocalFolderSource(directory, timeout, secure_history=secure_history)
    return run_audit_batch(source, LocalGitScanner(), GitHubAuditClient(), report, timeout)


def _prepare_remote_source(
    args: argparse.Namespace, secure_history: dict[str, dict],
) -> _StaticTargetSource:
    if args.org is not None:
        source = GitHubOrgSource(
            args.org,
            args.timeout,
            include_forks=args.include_forks,
            include_archived=args.include_archived,
            secure_history=secure_history,
        )
    else:
        user_login = None if args.user is _AUTH_USER else args.user
        source = GitHubUserSource(
            user_login,
            args.timeout,
            include_forks=args.include_forks,
            include_archived=args.include_archived,
            secure_history=secure_history,
        )
    return _StaticTargetSource(source.discover())


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    is_remote = args.user is not None or args.org is not None
    if not is_remote:
        try:
            repositories(args.directory)
        except OSError as error:
            print(f"Cannot scan directory: {error}", file=sys.stderr)
            return 2

    base_dir = Path.cwd() if is_remote else args.directory
    try:
        secure_path = _resolve_secure_report_path(
            base_dir, args.secure_report, args.no_secure_report,
        )
        if secure_path is not None and args.report.resolve() == secure_path.resolve():
            print(
                f"Audit --report path cannot overwrite loaded secure-gh report: {secure_path.resolve()}",
                file=sys.stderr,
            )
            return 2
        secure_history = load_report(secure_path) if secure_path is not None else {}
    except (OSError, ValueError) as error:
        print(f"Cannot load secure-gh report: {error}", file=sys.stderr)
        return 2

    if not args.report.resolve().parent.is_dir():
        print(f"Cannot write report: parent directory does not exist: {args.report.parent}", file=sys.stderr)
        return 2

    if is_remote:
        try:
            source = _prepare_remote_source(args, secure_history)
        except (RuntimeError, ValueError) as error:
            print(f"Cannot list GitHub repositories: {error}", file=sys.stderr)
            return 2
        scanner = GitHubApiScanner()
    else:
        source = LocalFolderSource(args.directory, args.timeout, secure_history=secure_history)
        scanner = LocalGitScanner()

    github_client = GitHubAuditClient()
    try:
        return run_audit_batch(source, scanner, github_client, args.report, args.timeout)
    except OSError as error:
        print(f"Cannot write report: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
