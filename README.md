# secure-gh

CLI utilities for hardening and auditing collections of GitHub repositories—either
local checkouts in a directory, all repositories owned by a GitHub user, or all
repositories in a GitHub organization (without needing local clones).

- **`secure_gh.py`** — Runs `gh secure --yes` across local child GitHub repositories, a GitHub user's repositories, or a GitHub organization's repositories, with optional `--features`, `--dry-run`, timeouts, JSON reporting, resume support, and an optional `--audit` pass.
- **`audit_gh.py`** — Runs a read-only compromise and push-access audit across local child GitHub repositories, a GitHub user's repositories, or a GitHub organization's repositories without modifying working trees, Git refs, or GitHub settings.

**USE AT YOUR OWN RISK** - I have tested them on my own system but can't guarantee safety elsewhere.

## Prerequisites

- Python 3.11+
- [`uv`](https://docs.astral.sh/uv/)
- `git`
- Authenticated [GitHub CLI (`gh`)](https://cli.github.com/)
- The [`gh secure`](https://blog.github.com/security/secure-your-repository-in-two-minutes-gh-secure/) extension (required for `secure_gh.py`; `audit_gh.py` uses `gh api` directly)

## Installation

```sh
git clone <repo-url>
cd secure-gh
uv sync
```

## Securing Repositories (`secure_gh.py`)

Runs `gh secure --yes` sequentially across either:

- Every immediate child directory with a `.git` directory or file (including Git worktrees; does not recurse into nested subdirectories),
- All GitHub repositories owned by a user (`--user [LOGIN]`), or
- All GitHub repositories belonging to an organization (`--org ORG`, including accessible private repositories), using `gh secure --repo <owner/name> --yes` without requiring local checkouts.

### Usage

Secure all repositories owned by the authenticated GitHub user (public + private) and immediately run the compromise audit:

```sh
uv run python secure_gh.py --user --audit
```

Preview enabling non-blocking features (skipping `branch-protection`) across a GitHub organization:

```sh
uv run python secure_gh.py --org <org-name> --features vulnerability-reporting,secret-scanning,dependabot,code-scanning --dry-run
```

Secure repositories for a specific GitHub user (or omit `--audit` to only run `gh secure`):

```sh
uv run python secure_gh.py --user <username>
```

Secure local child repositories in a directory:

```sh
uv run python secure_gh.py /path/to/repos
```

Or run from another directory using `--project`:

```sh
uv run --project /path/to/secure-gh python /path/to/secure-gh/secure_gh.py /path/to/repos
```

### Options

- `directory` — Optional directory containing child repositories (default: current working directory when neither `--user` nor `--org` is set; cannot be combined with `--user` or `--org`).
- `--user [LOGIN]` — Target all GitHub repositories owned by `LOGIN`, or the authenticated `gh` user when `LOGIN` is omitted. When targeting the authenticated user (whether omitted or matching your own login), both public and private repositories are included; for other users, public owned repositories are listed.
- `--org ORG` — Target all GitHub repositories belonging to organization `ORG` via `/orgs/<ORG>/repos` (includes accessible private repositories; cannot be combined with `--user` or `directory`).
- `--include-forks` — Include forked repositories in `--user` / `--org` mode (skipped by default).
- `--include-archived` — Include archived repositories in `--user` / `--org` mode (skipped by default).
- `--features FEATURES` — Comma-separated (or repeated) `gh secure` feature names or shorthands (`branch-protection`/`bp`, `vulnerability-reporting`/`vr`, `secret-scanning`/`ss`, `dependabot`/`dep`, `code-scanning`/`cs`, `immutable-releases`/`ir`) to pass to `gh secure` instead of enabling all features.
- `--dry-run` — Pass `--dry-run` to `gh secure` to preview changes without modifying GitHub settings.
- `--audit` — Run the compromise audit after securing repositories, reusing the generated `secure-gh-report.json`.
- `--audit-report PATH` — JSON audit report path when using `--audit` (default: `secure-gh-audit-report.json` next to `--report`).
- `--report PATH` — JSON report output path (default: `secure-gh-report.json` in the current working directory; parent directory must exist).
- `--skip-processed` — Resume using an existing report: skip repositories previously recorded as `ok` or `skipped`, retry failures (including timeouts), and process new repositories. Works for both local paths and remote `owner/repo` slugs.
- `--timeout SECONDS` — Maximum execution time per command in seconds (default: `120`).

### Behavior & Reporting

- **Remote & account filtering:** In local mode, each repository is checked with `git remote -v`; repositories without a `github.com` fetch remote (e.g., Bitbucket, GitLab, local paths, or GitHub Enterprise hosts) are recorded as `skipped`. In `--user` and `--org` modes, forks and archived repositories are recorded as `skipped` unless `--include-forks` / `--include-archived` are set.
- **Timeouts & isolation:** Commands run non-interactively (`stdin` closed). On timeout, the command's process group is terminated, captured output and a failure reason are saved, and processing continues. A timed-out command may have made partial changes before termination.
- **Incremental JSON report:** Updated after each repository with repository path or `owner/repo` slug, exit code, `stdout`, `stderr`, `status` (`ok`, `failed`, or `skipped`), and `stage` (`remote-check`, `filter`, or `secure`). With `--skip-processed`, existing records are preserved; an invalid report stops execution without overwriting it.

### Exit Codes (`secure_gh.py`)

- `0` — Success (including empty directories/accounts or all repositories skipped; when `--audit` is used, audit must also be clean)
- `1` — One or more command failures/timeouts (or flagged/errored repositories when `--audit` is used)
- `2` — Invalid arguments, unreadable directory, GitHub listing failure, or report I/O error

## Compromise & Access Audit (`audit_gh.py`)

Runs a read-only audit across local child GitHub repositories, all repositories
owned by a GitHub user (`--user [LOGIN]`), or all repositories in a GitHub
organization (`--org ORG`) to check for common compromise indicators and
unexpected push access:

1. **Force-push activity:** Queries `gh api --paginate repos/<owner>/<repo>/activity?activity_type=force_push` and prints a link to `<repo>/activity?activity_type=force_push`.
2. **Long `*.config.*` lines across every branch:** Inspects every branch read-only (via local Git objects in local mode, or via the GitHub Branches/Trees/Blobs APIs in `--user` mode—never modifying working trees or cloning to disk) and flags any `*.config.*` file anywhere in the repository with a line longer than 1,000 characters.
3. **`package.json` `"node init"` across every branch:** Searches every `package.json` across all branches for `"node init"` (case-insensitive).
4. **Push-access collaborators (read-only):** Queries `gh api --paginate repos/<owner>/<repo>/collaborators`, records all collaborators with `push`, `maintain`, or `admin` access, flags non-owner collaborators for manual review, and prints a link to `<repo>/settings/access`.

### Usage

Audit all repositories owned by the authenticated GitHub user (no local clones needed):

```sh
uv run python audit_gh.py --user
```

Audit repositories for a specific GitHub user:

```sh
uv run python audit_gh.py --user <username> --report /path/to/secure-gh-audit-report.json
```

Audit all repositories in a GitHub organization (including accessible private repos):

```sh
uv run python audit_gh.py --org <org-name>
```

Audit local child repositories in a directory:

```sh
uv run python audit_gh.py /path/to/repos --timeout 60
```

### Options

- `directory` — Optional directory containing child repositories (default: current working directory when neither `--user` nor `--org` is set; cannot be combined with `--user` or `--org`).
- `--user [LOGIN]` — Audit all GitHub repositories owned by `LOGIN` (or the authenticated `gh` user if omitted) via the GitHub API without local clones.
- `--org ORG` — Audit all GitHub repositories belonging to organization `ORG` (including accessible private repos) via the GitHub API without local clones.
- `--include-forks` — Include forked repositories in `--user` / `--org` mode (skipped by default).
- `--include-archived` — Include archived repositories in `--user` / `--org` mode (skipped by default).
- `--report PATH` — JSON audit report path (default: `secure-gh-audit-report.json`).
- `--secure-report PATH` — Path to an existing `secure-gh-report.json` used to skip repositories previously marked `skipped` or `failed`. If omitted, `<directory>/secure-gh-report.json` (or `./secure-gh-report.json` in `--user` mode) is loaded automatically when present.
- `--no-secure-report` — Ignore `secure-gh-report.json` even if present and audit all discovered repositories.
- `--timeout SECONDS` — Maximum execution time per command in seconds (default: `120`).

### Behavior & Reporting

- **Reusing `secure-gh-report.json`:** When a `secure-gh-report.json` is loaded, repositories recorded as `skipped` or `failed` there (matched by absolute path in local mode or `owner/repo` slug in `--user` mode) are skipped automatically without running Git or GitHub API checks. `audit_gh.py` refuses to overwrite a loaded `secure-gh-report.json` with `--report`.
- **Multiple remotes (local mode):** When a repository has multiple `github.com` fetch remotes, `origin` is preferred; otherwise the first `github.com` fetch remote is used.
- **Fault isolation:** If one check fails (for example, HTTP `403` on `/collaborators` or a truncated GitHub tree response), remaining checks still run and their findings are preserved in both the terminal summary and the JSON report.

### Exit Codes (`audit_gh.py`)

- `0` — Clean audit (no findings and no check errors)
- `1` — One or more repositories flagged and/or one or more check errors
- `2` — Invalid arguments, unreadable directory, GitHub listing failure, invalid/unreadable `secure-gh-report.json`, or report I/O error

## Development & Tests

Run the test suite with:

```sh
uv run pytest
```

Tests use fake `gh` executables and temporary Git repositories; they make no network requests and do not modify real GitHub repositories.

## Acknowledgments & References

- GitHub Security Blog: [Secure your repository in two minutes with `gh secure`](https://blog.github.com/security/secure-your-repository-in-two-minutes-gh-secure/)
- Repository compromise audit checklist inspired by posts from [@nykdotdev](https://x.com/nykdotdev/status/2135803023020708249) and [@tapasadhikary](https://x.com/tapasadhikary/status/2135690127372390686)
