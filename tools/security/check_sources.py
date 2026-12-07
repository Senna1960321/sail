#!/usr/bin/env python3
"""Validate workspace and standalone manifests and Cargo.lock files against the source policy."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
import urllib.parse
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = ROOT / "tools/security/policy.toml"
FULL_REV = re.compile(r"[0-9a-f]{40}")
CHECKSUM = re.compile(r"[0-9a-f]{64}")
CRATES_IO_URL = "https://github.com/rust-lang/crates.io-index"
CRATES_IO = f"registry+{CRATES_IO_URL}"


def load_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise RuntimeError(f"cannot read {path.relative_to(ROOT)}: {error}") from error


def dependency_specs(value: Any, location: str = ""):
    if isinstance(value, dict):
        if "git" in value or "registry" in value or "registry-index" in value:
            yield location, value
        for key, child in value.items():
            child_location = f"{location}.{key}" if location else str(key)
            yield from dependency_specs(child, child_location)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from dependency_specs(child, f"{location}[{index}]")


def normalize_repo(url: str) -> str:
    return url[:-4] if url.endswith(".git") else url


def check_manifest(
    relative: str,
    allowed: dict[str, str],
    manifest_git_seen: set[str],
    errors: list[str],
    evidence: list[str],
) -> None:
    path = ROOT / relative
    if not path.is_file():
        errors.append(f"manifest does not exist: {relative}")
        return
    try:
        manifest = load_toml(path)
    except RuntimeError as error:
        errors.append(str(error))
        return
    if "registries" in manifest:
        errors.append(f"{relative}: custom [registries] table is forbidden")
    if "source" in manifest:
        errors.append(f"{relative}: custom [source] replacement table is forbidden")
    for location, spec in dependency_specs(manifest):
        if "registry" in spec:
            errors.append(
                f"{relative}:{location}: unapproved custom registry {spec.get('registry')!r}"
            )
        if "registry-index" in spec and spec.get("registry-index") != CRATES_IO_URL:
            errors.append(
                f"{relative}:{location}: unapproved registry-index {spec.get('registry-index')!r}"
            )
        if "git" not in spec:
            continue
        url = spec.get("git")
        rev = spec.get("rev")
        if not isinstance(url, str):
            errors.append(f"{relative}:{location}: git URL is not a string")
            continue
        normalized = normalize_repo(url)
        manifest_git_seen.add(normalized)
        if "branch" in spec or "tag" in spec:
            errors.append(f"{relative}:{location}: branch/tag Git specifiers are forbidden")
        if not isinstance(rev, str) or not FULL_REV.fullmatch(rev):
            errors.append(f"{relative}:{location}: rev must be a full lowercase 40-hex commit")
            continue
        expected = allowed.get(normalized)
        if expected is None:
            errors.append(f"{relative}:{location}: unapproved Git repository {url}")
        elif rev != expected:
            errors.append(
                f"{relative}:{location}: revision {rev} differs from approved {expected}"
            )
        else:
            evidence.append(f"manifest {relative}:{location} -> {url}@{rev}")


def check_lock_packages(
    lock_relative: str,
    lock: dict[str, Any],
    allowed: dict[str, str],
    lock_git_seen: set[str],
    errors: list[str],
    evidence: list[str],
    prefix_errors: bool = False,
) -> int:
    prefix = f"{lock_relative}: " if prefix_errors else ""
    packages = lock.get("package", [])
    if not isinstance(packages, list):
        errors.append(f"{lock_relative}: invalid [[package]] table")
        return 0
    for package in packages:
        if not isinstance(package, dict):
            errors.append(f"{lock_relative}: invalid package entry")
            continue
        name = package.get("name", "<unknown>")
        version = package.get("version", "<unknown>")
        source = package.get("source")
        if source is None:
            continue
        if not isinstance(source, str):
            errors.append(f"{prefix}{name} {version}: non-string package source")
            continue
        if source.startswith("registry+"):
            if source != CRATES_IO:
                errors.append(f"{prefix}{name} {version}: unapproved registry source {source}")
            checksum = package.get("checksum")
            if not isinstance(checksum, str) or not CHECKSUM.fullmatch(checksum):
                errors.append(
                    f"{prefix}{name} {version}: registry package lacks a SHA-256 checksum"
                )
            continue
        if not source.startswith("git+"):
            errors.append(f"{prefix}{name} {version}: unsupported source {source}")
            continue

        parsed = urllib.parse.urlsplit(source[4:])
        repo = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
        normalized = normalize_repo(repo)
        query = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
        revisions = query.get("rev", [])
        locked_rev = parsed.fragment
        lock_git_seen.add(normalized)
        expected = allowed.get(normalized)
        if expected is None:
            errors.append(f"{prefix}{name} {version}: unapproved Git repository {repo}")
        if len(revisions) != 1 or not FULL_REV.fullmatch(revisions[0]):
            errors.append(
                f"{prefix}{name} {version}: lock source must contain one full ?rev= commit"
            )
            continue
        requested_rev = revisions[0]
        if not FULL_REV.fullmatch(locked_rev):
            errors.append(f"{prefix}{name} {version}: lock source fragment is not a full commit")
        elif requested_rev != locked_rev:
            errors.append(
                f"{prefix}{name} {version}: requested revision {requested_rev} resolved to {locked_rev}"
            )
        if expected is not None and requested_rev != expected:
            errors.append(
                f"{prefix}{name} {version}: lock revision {requested_rev} differs from approved {expected}"
            )
        if expected == requested_rev == locked_rev:
            evidence.append(f"lock {lock_relative} {name} {version} -> {repo}@{locked_rev}")
    return len(packages)


def main() -> int:
    errors: list[str] = []
    evidence: list[str] = []

    try:
        policy = load_toml(POLICY_PATH)
    except RuntimeError as error:
        print(f"source-check: ERROR: {error}", file=sys.stderr)
        return 2

    if policy.get("schema") != 1:
        print("source-check: ERROR: unsupported policy schema", file=sys.stderr)
        return 2

    allowed: dict[str, str] = {}
    for item in policy.get("git", []):
        url, rev = item.get("url"), item.get("rev")
        if not isinstance(url, str) or not isinstance(rev, str) or not FULL_REV.fullmatch(rev):
            print("source-check: ERROR: invalid [[git]] policy entry", file=sys.stderr)
            return 2
        key = normalize_repo(url)
        if key in allowed:
            print(f"source-check: ERROR: duplicate Git policy for {url}", file=sys.stderr)
            return 2
        allowed[key] = rev

    root_manifest = load_toml(ROOT / "Cargo.toml")
    workspace = root_manifest.get("workspace", {})
    actual_manifests = {"Cargo.toml"}
    for member in workspace.get("members", []):
        matches = sorted(ROOT.glob(member))
        if not matches:
            errors.append(f"workspace member pattern has no match: {member}")
        for match in matches:
            manifest = match / "Cargo.toml" if match.is_dir() else match
            actual_manifests.add(manifest.relative_to(ROOT).as_posix())

    raw_manifests = policy.get("manifests", [])
    if not isinstance(raw_manifests, list) or not all(isinstance(m, str) for m in raw_manifests):
        print("source-check: ERROR: policy manifests must be a list of strings", file=sys.stderr)
        return 2
    configured_manifests = set(raw_manifests)
    for missing in sorted(actual_manifests - configured_manifests):
        errors.append(f"workspace manifest missing from policy: {missing}")
    for stale in sorted(configured_manifests - actual_manifests):
        errors.append(f"policy manifest is not a workspace member: {stale}")

    raw_standalone = policy.get("standalone_manifests", [])
    if not isinstance(raw_standalone, list) or not all(isinstance(m, str) for m in raw_standalone):
        print(
            "source-check: ERROR: policy standalone_manifests must be a list of strings",
            file=sys.stderr,
        )
        return 2
    if len(raw_standalone) != len(set(raw_standalone)):
        print("source-check: ERROR: duplicate standalone_manifests entry", file=sys.stderr)
        return 2
    standalone_manifests = set(raw_standalone)
    for overlap in sorted(configured_manifests & standalone_manifests):
        errors.append(f"manifest listed in both manifests and standalone_manifests: {overlap}")

    all_policy_manifests = configured_manifests | standalone_manifests
    has_git = (ROOT / ".git").exists()
    if has_git:
        listed = subprocess.run(
            ["git", "ls-files", "-z", "--", "Cargo.toml", "**/Cargo.toml"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if listed.returncode == 0 and listed.stdout:
            tracked_manifests = {
                item.decode("utf-8") for item in listed.stdout[:-1].split(b"\0") if item
            }
            for untracked_policy in sorted(tracked_manifests - all_policy_manifests):
                errors.append(f"tracked manifest missing from policy: {untracked_policy}")

    manifest_git_seen: set[str] = set()
    for relative in sorted(configured_manifests):
        check_manifest(relative, allowed, manifest_git_seen, errors, evidence)
    for relative in sorted(standalone_manifests):
        check_manifest(relative, allowed, manifest_git_seen, errors, evidence)

    lock_relative = policy.get("lockfile")
    if not isinstance(lock_relative, str):
        print("source-check: ERROR: policy lockfile must be a string", file=sys.stderr)
        return 2
    lock_path = ROOT / lock_relative
    if not lock_path.is_file():
        errors.append(f"required lockfile is missing: {lock_relative}")
        lock = {}
    else:
        try:
            lock = load_toml(lock_path)
        except RuntimeError as error:
            errors.append(str(error))
            lock = {}

        if has_git:
            tracked = subprocess.run(
                ["git", "ls-files", "--error-unmatch", "--", lock_relative],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if tracked.returncode != 0:
                errors.append(
                    f"{lock_relative} is not tracked by Git; clean CI checkouts cannot audit it"
                )

    lock_git_seen: set[str] = set()
    locked_package_count = check_lock_packages(
        lock_relative, lock, allowed, lock_git_seen, errors, evidence, prefix_errors=False
    )
    checked_locks = {lock_relative}

    for standalone_rel in sorted(standalone_manifests):
        candidate_rel = (Path(standalone_rel).parent / "Cargo.lock").as_posix()
        if candidate_rel in checked_locks:
            continue
        checked_locks.add(candidate_rel)
        candidate_path = ROOT / candidate_rel
        if not candidate_path.is_file():
            continue
        try:
            standalone_lock = load_toml(candidate_path)
        except RuntimeError as error:
            errors.append(str(error))
            continue
        if has_git:
            ignored = subprocess.run(
                ["git", "check-ignore", "-q", "--", candidate_rel],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if ignored.returncode != 0:
                tracked = subprocess.run(
                    ["git", "ls-files", "--error-unmatch", "--", candidate_rel],
                    cwd=ROOT,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
                if tracked.returncode != 0:
                    errors.append(
                        f"{candidate_rel} is not tracked by Git; clean CI checkouts cannot audit it"
                    )
        locked_package_count += check_lock_packages(
            candidate_rel,
            standalone_lock,
            allowed,
            lock_git_seen,
            errors,
            evidence,
            prefix_errors=True,
        )

    for unused in sorted(set(allowed) - (manifest_git_seen | lock_git_seen)):
        errors.append(f"approved Git repository is unused: {unused}")

    for line in evidence:
        print(f"source-check: evidence: {line}")
    if errors:
        for error in errors:
            print(f"source-check: VIOLATION: {error}", file=sys.stderr)
        print(f"source-check: FAIL ({len(errors)} violation(s))", file=sys.stderr)
        return 1
    print(
        f"source-check: PASS ({len(configured_manifests)} workspace manifests, "
        f"{len(standalone_manifests)} standalone manifests, "
        f"{locked_package_count} locked packages)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
