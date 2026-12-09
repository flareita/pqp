#!/usr/bin/env python3
# Copyright 2026 flare
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build pqp release binaries for every supported platform.

The script writes the binaries and their checksums to ``dist/`` using the
same names as the published releases:

    dist/pqp-<version>-macos-arm64
    dist/pqp-<version>-macos-x86_64
    dist/pqp-<version>-linux-arm64
    dist/pqp-<version>-linux-x86_64
    dist/pqp-<version>-windows-x86_64.exe
    dist/SHA256SUMS

Native targets are built with ``cargo build``.  Cross targets use
``cargo zigbuild`` (https://github.com/rust-cross/cargo-zigbuild), which
needs Zig and the corresponding Rust target.  Missing Rust targets are
installed with ``rustup target add``.

Examples:
    python3 build.py                  # build every target
    python3 build.py linux-x86_64     # build one target
    python3 build.py --clean          # remove previous pqp-* files first
    python3 build.py --list           # show targets and the build method
    python3 build.py --dry-run        # print commands without running them
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"


@dataclass(frozen=True)
class Target:
    label: str
    triple: str
    exe_suffix: str = ""


# The labels are the platform part of the release file names.
TARGETS = (
    Target("macos-arm64", "aarch64-apple-darwin"),
    Target("macos-x86_64", "x86_64-apple-darwin"),
    Target("linux-arm64", "aarch64-unknown-linux-musl"),
    Target("linux-x86_64", "x86_64-unknown-linux-musl"),
    Target("windows-x86_64", "x86_64-pc-windows-gnu", ".exe"),
)


def format_command(command: list[str]) -> str:
    """Return a readable command line for logging."""
    return " ".join(shlex.quote(part) for part in command)


def run(command: list[str], *, dry_run: bool = False) -> None:
    print("+ " + format_command(command), flush=True)
    if dry_run:
        return
    try:
        subprocess.run(command, cwd=ROOT, check=True)
    except FileNotFoundError as error:
        raise SystemExit(f"missing command: {command[0]}") from error
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode) from error


def package_version() -> str:
    """Read the version from Cargo.toml through Cargo itself."""
    try:
        output = subprocess.check_output(
            ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
            cwd=ROOT,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"cannot read Cargo metadata: {error}") from error

    for package in json.loads(output)["packages"]:
        if package["name"] == "pqp":
            return package["version"]
    raise SystemExit("cannot find the pqp package in Cargo.toml")


def host_triple() -> str:
    """Return the target triple of the machine running this script."""
    try:
        output = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"cannot run rustc: {error}") from error

    match = re.search(r"^host: (\S+)$", output, re.MULTILINE)
    if not match:
        raise SystemExit("cannot determine the host target from `rustc -vV`")
    return match.group(1)


def installed_targets() -> set[str]:
    """Return the Rust targets installed with rustup (empty if unavailable)."""
    try:
        output = subprocess.check_output(
            ["rustup", "target", "list", "--installed"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError):
        return set()
    return set(output.split())


def ensure_target(triple: str, *, dry_run: bool) -> None:
    installed = installed_targets()
    # If rustup is unavailable, let Cargo produce its own error.
    if not installed or triple in installed:
        return
    print(f"Rust target {triple} is not installed; adding it with rustup.")
    run(["rustup", "target", "add", triple], dry_run=dry_run)


def require_tool(name: str, hint: str) -> None:
    if shutil.which(name) is None:
        raise SystemExit(f"missing `{name}`. {hint}")


def build(
    target: Target,
    host: str,
    *,
    strip: bool,
    dry_run: bool,
) -> Path:
    cross = target.triple != host
    if cross:
        require_tool(
            "cargo-zigbuild",
            "Install it with `cargo install --locked cargo-zigbuild`.",
        )
        require_tool(
            "zig",
            "Install Zig, for example with `brew install zig` or `pip install ziglang`.",
        )

    ensure_target(target.triple, dry_run=dry_run)

    cargo_command = "zigbuild" if cross else "build"
    command = [
        "cargo",
        cargo_command,
        "--release",
        "--locked",
        "--bin",
        "pqp",
        "--target",
        target.triple,
    ]
    if strip:
        command.extend(["--config", 'profile.release.strip="symbols"'])

    run(command, dry_run=dry_run)

    binary = ROOT / "target" / target.triple / "release" / ("pqp" + target.exe_suffix)
    if not dry_run and not binary.is_file():
        raise SystemExit(f"build succeeded but {binary} is missing")
    return binary


def install(binary: Path, target: Target, version: str, *, dry_run: bool) -> Path:
    DIST.mkdir(exist_ok=True)
    destination = DIST / f"pqp-{version}-{target.label}{target.exe_suffix}"
    if dry_run:
        print(f"  -> {destination}")
    else:
        shutil.copy2(binary, destination)
        print(f"  -> {destination}")
    return destination


def clean_dist(*, dry_run: bool) -> None:
    """Remove previous pqp-* release files and SHA256SUMS."""
    if not DIST.is_dir():
        return

    for path in sorted(DIST.glob("pqp-*")):
        if not path.is_file():
            continue
        if dry_run:
            print(f"[dry-run] remove {path}")
        else:
            path.unlink()
            print(f"removed {path}")

    checksums = DIST / "SHA256SUMS"
    if checksums.is_file():
        if dry_run:
            print(f"[dry-run] remove {checksums}")
        else:
            checksums.unlink()
            print(f"removed {checksums}")


def write_checksums(version: str, *, dry_run: bool) -> None:
    files = sorted(path for path in DIST.glob(f"pqp-{version}-*") if path.is_file())
    lines = []
    for path in files:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.name}\n")

    checksums = DIST / "SHA256SUMS"
    if dry_run:
        print(f"[dry-run] would write {checksums} with {len(files)} entries")
        return

    DIST.mkdir(exist_ok=True)
    checksums.write_text("".join(lines), encoding="utf-8")
    print(f"wrote {checksums} with {len(files)} entries")


def install_licenses(*, dry_run: bool) -> None:
    """Copy license texts next to the binaries, for release archives."""
    for name in ("LICENSE-APACHE", "LICENSE-MIT", "THIRD-PARTY-LICENSES.md"):
        source = ROOT / name
        destination = DIST / name
        if dry_run:
            print(f"  -> {destination}")
        else:
            DIST.mkdir(exist_ok=True)
            shutil.copy2(source, destination)
            print(f"  -> {destination}")


def list_targets(host: str) -> None:
    print(f"host: {host}")
    for target in TARGETS:
        method = "native cargo build" if target.triple == host else "cargo zigbuild"
        print(f"  {target.label:16} {target.triple:32} {method}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build pqp release binaries for all supported platforms.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "targets",
        nargs="*",
        metavar="TARGET",
        help="target label or Rust triple (default: all targets)",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="list the supported targets and exit",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="remove previous pqp-* files from dist/ before building",
    )
    parser.add_argument(
        "--no-strip",
        action="store_true",
        help="keep debug symbols in the release binaries",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the commands without running them",
    )
    args = parser.parse_args()

    host = host_triple()
    if args.list:
        list_targets(host)
        return 0

    version = package_version()
    print(f"pqp {version} (host: {host})")

    by_name: dict[str, Target] = {}
    for target in TARGETS:
        by_name[target.label] = target
        by_name[target.triple] = target

    if args.targets:
        unknown = [name for name in args.targets if name not in by_name]
        if unknown:
            parser.error(
                "unknown target(s): "
                + ", ".join(unknown)
                + "; use --list to see the supported targets"
            )
        selected: list[Target] = []
        for name in args.targets:
            target = by_name[name]
            if target not in selected:
                selected.append(target)
    else:
        selected = list(TARGETS)

    if args.clean:
        clean_dist(dry_run=args.dry_run)

    for target in selected:
        print(f"\n==> {target.label} ({target.triple})")
        binary = build(
            target,
            host,
            strip=not args.no_strip,
            dry_run=args.dry_run,
        )
        install(binary, target, version, dry_run=args.dry_run)

    write_checksums(version, dry_run=args.dry_run)
    install_licenses(dry_run=args.dry_run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
