"""Read-only release policy, shared by dry runs and publication."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

NUMBER = r"(0|[1-9][0-9]*)"
IDENTIFIER = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER = re.compile(
    rf"v{NUMBER}\.{NUMBER}\.{NUMBER}(?:-({IDENTIFIER}(?:\.{IDENTIFIER})*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", re.ASCII)
SUFFIXES = (
    "linux_amd64.tar.gz", "linux_arm64.tar.gz", "linux_386.tar.gz",
    "linux_armv7.tar.gz", "darwin_amd64.tar.gz", "darwin_arm64.tar.gz",
    "windows_amd64.zip",
)


def validate(tag):
    match = SEMVER.fullmatch(tag)
    if not match or len(tag) > 128:
        raise ValueError("Expected strict SemVer with a v prefix, at most 128 bytes")
    return match


def aliases(tag, releases):
    match = validate(tag)
    # Build metadata carries no precedence. Such releases get exact tags only;
    # existing variants still prevent downgrading an alias to a lower version.
    if match[4] is not None or "+" in tag:
        return []
    candidate = tuple(map(int, match.groups()[:3]))
    versions = [candidate]
    for release in releases:
        if release["draft"] or release["prerelease"]:
            continue
        other = SEMVER.fullmatch(release["tag_name"])
        if other and other[4] is None:
            versions.append(tuple(map(int, other.groups()[:3])))
    major, minor, _ = candidate
    result = []
    if candidate == max(v for v in versions if v[:2] == candidate[:2]):
        result.append(f"{major}.{minor}")
    if candidate == max(v for v in versions if v[0] == major):
        result.append(str(major))
    if candidate == max(versions):
        result.append("latest")
    return result


def artifacts(tag, directory):
    validate(tag)
    expected = {f"mieru-dbby_{tag}_{suffix}" for suffix in SUFFIXES}
    actual = {p.name for p in directory.iterdir()}
    if actual != expected | {"SHA256SUMS.txt"}:
        raise ValueError("Expected exactly seven archives and SHA256SUMS.txt")
    entries = []
    for line in (directory / "SHA256SUMS.txt").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match or match[2] not in expected:
            raise ValueError("Unexpected checksum entry")
        entries.append(match[2])
        if hashlib.sha256((directory / match[2]).read_bytes()).hexdigest() != match[1]:
            raise ValueError("Artifact checksum mismatch")
    if len(entries) != 7 or set(entries) != expected:
        raise ValueError("Missing or duplicate checksum entries")


def assets(release, directory, existing):
    expected = {p.name: p for p in directory.iterdir()}
    present = {p.name: p for p in existing.iterdir()}
    if present.keys() - expected.keys():
        raise ValueError("Existing release contains unexpected assets")
    for name, path in present.items():
        if hashlib.sha256(path.read_bytes()).digest() != hashlib.sha256(expected[name].read_bytes()).digest():
            raise ValueError(f"Existing asset differs: {name}; refusing replacement")
    missing = sorted(expected.keys() - present.keys())
    if release is not None and not release["draft"] and missing:
        raise ValueError("Published release is incomplete; refusing modification")
    return missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("validate", "preflight"))
    args = parser.parse_args()
    tag = os.environ.get("REQUESTED_TAG", "") if args.command == "validate" else os.environ["TAG"]
    match = validate(tag)
    if args.command == "validate":
        publish = os.environ["GITHUB_EVENT_NAME"] == "push" or os.environ["DRY_RUN"] == "false"
        if publish and os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch" and os.environ["GITHUB_REF"] != "refs/heads/main":
            raise ValueError("Manual publication must be dispatched from main")
        values = dict(tag=tag, version=tag.replace("+", "_"), major=match[1], minor=match[2],
                      prerelease=str(match[4] is not None).lower(), publish=str(publish).lower())
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            for key, value in values.items():
                print(f"{key}={value}", file=output)
        return
    state = Path(os.environ["RELEASE_STATE_DIR"])
    releases = [release for page in json.loads((state / "releases.json").read_text()) for release in page]
    rolling = aliases(tag, releases)
    (state / "rolling-aliases.txt").write_text("".join(f"{alias}\n" for alias in rolling))
    (state / "latest.txt").write_text(str("latest" in rolling).lower())
    release = next((r for r in releases if r["tag_name"] == tag), None)
    (state / "release-state.json").write_text(json.dumps(release))
    artifacts(tag, Path("dist"))


if __name__ == "__main__":
    main()
