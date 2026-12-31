"""Run gh secure --yes across local child Git repositories or a GitHub user/org's repositories."""

import argparse
import math
from pathlib import Path
import sys

import audit_gh
from github_api import list_org_repos, list_user_repos, validate_github_login
from repo_utils import (
    load_report,
    remote_skip_reason,
    repositories,
    result_status,
    run_command,
    write_report,
)

_AUTH_USER = object()
_FEATURE_ALIASES = {
    "branch-protection": "branch-protection",
    "bp": "branch-protection",
    "vulnerability-reporting": "vulnerability-reporting",
    "vr": "vulnerability-reporting",
    "secret-scanning": "secret-scanning",
    "ss": "secret-scanning",
    "dependabot": "dependabot",
    "dep": "dependabot",
    "code-scanning": "code-scanning",
    "cs": "code-scanning",
    "immutable-releases": "immutable-releases",
    "ir": "immutable-releases",
}


def parse_features(raw_values: list[str] | None) -> list[str]:
    if not raw_values:
        return []
    selected: list[str] = []
    seen: set[str] = set()
    for value in raw_values:
        for token in value.split(","):
            name = token.strip().lower()
            if not name:
                raise ValueError(f"Invalid empty feature name in {value!r}")
            canonical = _FEATURE_ALIASES.get(name)
            if canonical is None:
                valid = ", ".join(sorted(set(_FEATURE_ALIASES.values())))
                raise ValueError(f"Unknown gh secure feature {token.strip()!r}; valid features: {valid}")
            if canonical not in seen:
                seen.add(canonical)
                selected.append(canonical)
    return selected


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=None)
    parser.add_argument(
        "--user", nargs="?", const=_AUTH_USER, default=None, metavar="LOGIN",
        help="Secure all GitHub repos owned by LOGIN (or the authenticated gh user if omitted)",
    )
    parser.add_argument(
        "--org", default=None, metavar="ORG",
        help="Secure all GitHub repos belonging to organization ORG (including accessible private repos)",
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
        "--features", action="append", default=None, metavar="FEATURES",
        help="Comma-separated (or repeated) gh secure feature names/shorthands to enable (default: all)",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Pass --dry-run to gh secure to preview changes without modifying GitHub settings",
    )
    parser.add_argument(
        "--skip-processed", action="store_true",
        help="Reuse successful and skipped results from the report; retry failures",
    )
    parser.add_argument(
        "--timeout", type=float, default=120,
        help="Maximum seconds per command (default: 120)",
    )
    parser.add_argument(
        "--report", type=Path, default=Path("secure-gh-report.json"),
        help="JSON report path (overwritten unless --skip-processed is used)",
    )
    parser.add_argument(
        "--audit", action="store_true",
        help="Run the compromise audit after securing repositories",
    )
    parser.add_argument(
        "--audit-report", type=Path, default=None,
        help="JSON audit report path when using --audit (default: secure-gh-audit-report.json next to --report)",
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
    try:
        args.features = parse_features(args.features)
    except ValueError as error:
        parser.error(str(error))
    if args.audit_report is not None and not args.audit:
        parser.error("--audit-report requires --audit")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a positive finite number")
    if not is_remote:
        args.directory = (args.directory or Path.cwd()).resolve()
        if not args.directory.is_dir():
            parser.error(f"Not a directory: {args.directory}")
    if args.audit:
        args.audit_report = args.audit_report or (args.report.parent / "secure-gh-audit-report.json")
        if args.audit_report.resolve() == args.report.resolve():
            parser.error("--audit-report cannot be the same path as --report")
    return args


def _secure_command(slug: str | None, features: list[str], dry_run: bool) -> list[str]:
    command = ["gh", "secure"]
    if slug is not None:
        command.extend(["--repo", slug])
    command.append("--yes")
    if dry_run:
        command.append("--dry-run")
    command.extend(features)
    return command


def secure_repository(repository, timeout, features=(), dry_run=False):
    remote_check = run_command(repository, ["git", "remote", "-v"], "remote-check", timeout)
    if remote_check["status"] == "failed":
        return remote_check
    reason = remote_skip_reason(remote_check["stdout"])
    if reason:
        return {
            **remote_check, "status": "skipped", "returncode": None,
            "reason": reason,
        }
    command = _secure_command(None, list(features), dry_run)
    print(f"Running {' '.join(command)}: {repository}", flush=True)
    return run_command(repository, command, "secure", timeout)


def secure_remote_repository(repo, timeout, features=(), dry_run=False):
    slug = repo["slug"]
    if repo["skip_reason"] is not None:
        return {
            "repository": slug, "returncode": None,
            "stdout": "", "stderr": "",
            "stage": "filter", "status": "skipped",
            "reason": repo["skip_reason"],
        }
    command = _secure_command(slug, list(features), dry_run)
    print(f"Running {' '.join(command)}", flush=True)
    result = run_command(Path.cwd(), command, "secure", timeout)
    return {**result, "repository": slug}


def print_summary(results, report):
    failures = [row for row in results if result_status(row) == "failed"]
    skipped = sum(result_status(row) == "skipped" for row in results)
    print(f"{len(results)} repositories processed; {skipped} skipped; {len(failures)} failed.")
    for failure in failures:
        print(f"  FAILED: {failure['repository']} (exit: {failure['returncode']})")
    print(f"Report: {report.resolve()}")
    return int(bool(failures))


def run_batch(repos, report, timeout, history, features=(), dry_run=False):
    results = []
    write_report(report, list(history.values()))
    for repository in repos:
        previous = history.get(str(repository.resolve()))
        if previous and result_status(previous) in {"ok", "skipped"}:
            results.append(previous)
            print(f"  Already processed: {repository.name}", flush=True)
            continue
        result = secure_repository(repository, timeout, features=features, dry_run=dry_run)
        results.append(result)
        history[str(repository.resolve())] = result
        write_report(report, list(history.values()))
        reason = f" ({result['reason']})" if "reason" in result else ""
        print(f"  {result['status'].upper()}: {repository.name}{reason}", flush=True)
    return print_summary(results, report)


def run_remote_batch(repos, report, timeout, history, features=(), dry_run=False):
    results = []
    lower_keys = {key.lower(): key for key in history}
    write_report(report, list(history.values()))
    for repo in repos:
        slug = repo["slug"]
        existing_key = lower_keys.get(slug.lower())
        previous = history.get(existing_key) if existing_key is not None else None
        if previous is not None and result_status(previous) in {"ok", "skipped"}:
            results.append(previous)
            print(f"  Already processed: {slug}", flush=True)
            continue
        result = secure_remote_repository(repo, timeout, features=features, dry_run=dry_run)
        results.append(result)
        if existing_key is not None and existing_key != slug:
            del history[existing_key]
        history[slug] = result
        lower_keys[slug.lower()] = slug
        write_report(report, list(history.values()))
        reason = f" ({result['reason']})" if "reason" in result else ""
        print(f"  {result['status'].upper()}: {slug}{reason}", flush=True)
    return print_summary(results, report)


def _run_follow_up_audit(args, remote_repos, history):
    print("\n--- Running compromise audit ---\n", flush=True)
    try:
        if args.user is not None or args.org is not None:
            return audit_gh.audit_remote_repos(
                remote_repos, history, args.audit_report, args.timeout,
            )
        return audit_gh.audit_local_directory(
            args.directory, history, args.audit_report, args.timeout,
        )
    except OSError as error:
        print(f"Cannot write audit report: {error}", file=sys.stderr)
        return 2


def main(argv=None):
    args = parse_args(argv)
    if not args.report.resolve().parent.is_dir():
        print(f"Cannot write report: parent directory does not exist: {args.report.parent}", file=sys.stderr)
        return 2
    if args.audit and not args.audit_report.resolve().parent.is_dir():
        print(
            f"Cannot write audit report: parent directory does not exist: {args.audit_report.parent}",
            file=sys.stderr,
        )
        return 2
    try:
        history = load_report(args.report) if args.skip_processed else {}
    except (OSError, ValueError) as error:
        print(f"Cannot load report: {error}", file=sys.stderr)
        return 2

    remote_repos = None
    is_remote = args.user is not None or args.org is not None
    if is_remote:
        try:
            if args.org is not None:
                remote_repos = list_org_repos(
                    args.org,
                    args.timeout,
                    include_forks=args.include_forks,
                    include_archived=args.include_archived,
                )
            else:
                user_login = None if args.user is _AUTH_USER else args.user
                remote_repos = list_user_repos(
                    user_login,
                    args.timeout,
                    include_forks=args.include_forks,
                    include_archived=args.include_archived,
                )
        except (RuntimeError, ValueError) as error:
            print(f"Cannot list GitHub repositories: {error}", file=sys.stderr)
            return 2
        try:
            secure_exit = run_remote_batch(
                remote_repos,
                args.report,
                args.timeout,
                history,
                features=args.features,
                dry_run=args.dry_run,
            )
        except OSError as error:
            print(f"Cannot write report: {error}", file=sys.stderr)
            return 2
    else:
        try:
            repos = repositories(args.directory)
        except OSError as error:
            print(f"Cannot scan directory: {error}", file=sys.stderr)
            return 2
        try:
            secure_exit = run_batch(
                repos,
                args.report,
                args.timeout,
                history,
                features=args.features,
                dry_run=args.dry_run,
            )
        except OSError as error:
            print(f"Cannot write report: {error}", file=sys.stderr)
            return 2

    if not args.audit:
        return secure_exit
    audit_exit = _run_follow_up_audit(args, remote_repos, history)
    if audit_exit == 2:
        return 2
    return int(bool(secure_exit or audit_exit))


if __name__ == "__main__":
    sys.exit(main())
