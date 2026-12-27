"""Run repository quality, safety, and push-readiness checks without exposing secrets."""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

if __package__:
    from tools.preflight_checks import (
        example_secret_values_are_empty,
        gate_is_human_verified,
        requirements_are_pinned,
        scan_secret_patterns,
        streamlit_config_is_sane,
    )
else:
    from preflight_checks import (
        example_secret_values_are_empty,
        gate_is_human_verified,
        requirements_are_pinned,
        scan_secret_patterns,
        streamlit_config_is_sane,
    )

_SENSITIVE_PATHS = {".env", ".streamlit/secrets.toml"}
_GATE_TAGS = ("gate-b", "gate-c", "gate-d", "gate-e")


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _tracked_paths(root: Path) -> tuple[list[str], bool]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        check=False,
        capture_output=True,
    )
    if result.returncode:
        return [], False
    paths = [
        path.decode("utf-8", errors="replace")
        for path in result.stdout.split(b"\0")
        if path
    ]
    return paths, True


def _check_secrets(root: Path, tracked: list[str]) -> tuple[bool, list[str]]:
    sensitive_tracked = sorted(_SENSITIVE_PATHS.intersection(tracked))
    if sensitive_tracked:
        return False, [f"{json.dumps(path)} tracked=1 (not opened)" for path in sensitive_tracked]
    files: dict[str, bytes] = {}
    read_failed = False
    for relative_path in tracked:
        path = root / relative_path
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(root.resolve())
            if path.is_symlink() or not resolved.is_file():
                read_failed = True
                continue
            files[relative_path] = path.read_bytes()
        except (OSError, ValueError):
            read_failed = True
    result = scan_secret_patterns(files)
    details = [
        f"{json.dumps(path)} matches={count}"
        for path, count in sorted(result.findings.items())
    ]
    details.extend(
        f"{json.dumps(path)} PEM-header-only={count} (informational)"
        for path, count in sorted(result.pem_header_only.items())
    )
    example_files = {
        path: files[path].decode("utf-8", errors="replace")
        for path in tracked
        if path.endswith(".example") and path in files
    }
    filled_examples = example_secret_values_are_empty(example_files)
    details.extend(
        f"{json.dumps(path)} filled-secret-example-fields={count}"
        for path, count in sorted(filled_examples.items())
    )
    return result.clean and not read_failed and not filled_examples, details


def _check_ignored_sensitive_paths(root: Path, tracked: list[str]) -> bool:
    if _SENSITIVE_PATHS.intersection(tracked):
        return False
    return all(
        _git(root, "check-ignore", "-q", "--", relative_path).returncode == 0
        for relative_path in sorted(_SENSITIVE_PATHS)
    )


def _check_gate_tags(root: Path, status_text: str) -> bool:
    local_tags = _git(root, "tag", "--list")
    remote_tags = _git(root, "ls-remote", "--tags", "origin")
    if local_tags.returncode or remote_tags.returncode:
        return False
    local = set(local_tags.stdout.splitlines())
    remote = {
        line.split("\t", maxsplit=1)[1].removesuffix("^{}")
        for line in remote_tags.stdout.splitlines()
        if "\t" in line
    }
    return all(
        tag not in local | remote or gate_is_human_verified(status_text, tag)
        for tag in _GATE_TAGS
    )


def _check_clean_and_published(root: Path) -> tuple[bool, bool]:
    status = _git(root, "status", "--porcelain", "--untracked-files=normal")
    branch = _git(root, "symbolic-ref", "--quiet", "--short", "HEAD")
    upstream = _git(root, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}")
    if status.returncode or branch.returncode or upstream.returncode:
        return status.returncode == 0 and not status.stdout.strip(), False
    remote_ref = _git(root, "rev-parse", "--verify", upstream.stdout.strip())
    ancestor = subprocess.run(
        ["git", "merge-base", "--is-ancestor", upstream.stdout.strip(), "HEAD"],
        cwd=root,
        check=False,
        capture_output=True,
    )
    return not status.stdout.strip(), remote_ref.returncode == 0 and ancestor.returncode == 0


def _command_check(root: Path, name: str, command: list[str]) -> CheckResult:
    try:
        result = subprocess.run(command, cwd=root, check=False, capture_output=True)
    except OSError:
        return CheckResult(name, False)
    return CheckResult(name, result.returncode == 0)


def run_preflight(root: Path) -> int:
    """Run all checks, printing only statuses and credential-free path counts."""
    root = root.resolve()
    checks = [
        _command_check(root, "ruff", [sys.executable, "-m", "ruff", "check", "."]),
        _command_check(
            root,
            'pytest -m "not slow" -q',
            [sys.executable, "-m", "pytest", "-m", "not slow", "-q"],
        ),
        _command_check(root, "pip check", [sys.executable, "-m", "pip", "check"]),
    ]

    tracked, tracked_ok = _tracked_paths(root)
    secret_ok, secret_details = _check_secrets(root, tracked) if tracked_ok else (False, [])
    checks.append(CheckResult("tracked-file secret-pattern scan", secret_ok))
    for detail in secret_details:
        print(f"  {detail}")

    config_path = root / ".streamlit" / "config.toml"
    styles_path = root / "ui" / "theme" / "styles.css"
    try:
        config_ok = streamlit_config_is_sane(
            config_path.read_text(encoding="utf-8"),
            styles_path.read_text(encoding="utf-8"),
        )
    except OSError:
        config_ok = False
    checks.append(CheckResult("Streamlit config and navigation CSS", config_ok))

    requirement_files = {
        name: (root / name).read_text(encoding="utf-8")
        for name in ("requirements.txt", "requirements-dev.txt")
        if (root / name).is_file()
    }
    checks.append(
        CheckResult("requirements fully pinned", requirements_are_pinned(requirement_files))
    )
    checks.append(
        CheckResult(
            ".env and secrets file untracked and ignored",
            _check_ignored_sensitive_paths(root, tracked),
        )
    )
    try:
        status_text = (root / "docs" / "STATUS.md").read_text(encoding="utf-8")
    except OSError:
        status_text = ""
    checks.append(CheckResult("unverified gate tags absent", _check_gate_tags(root, status_text)))
    clean, published = _check_clean_and_published(root)
    checks.append(CheckResult("git worktree clean", clean))
    checks.append(CheckResult("branch has a published upstream", published))

    for check in checks:
        print(f"{'PASS' if check.passed else 'FAIL'} {check.name}")
    return 0 if all(check.passed for check in checks) else 1


if __name__ == "__main__":
    raise SystemExit(run_preflight(Path(__file__).resolve().parents[1]))
