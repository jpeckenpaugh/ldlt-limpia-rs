#!/usr/bin/env python3
"""Resumable crates.io publisher for ldlt-limpia-rs.

Publishes the unpublished country PII crates (0.1.0) followed by `limpia`
(0.1.3). Already-published crate versions are skipped by querying the
crates.io API, so re-running after a rate limit is safe.

By default the script stops on the first HTTP 429 rate-limit response and
prints the exact retry time. Pass `--wait` to sleep and retry automatically
within the same run.

Usage:
    python3 scripts/publish_release.py [--wait] [--verbose]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

# Order: new country crates first (all depend only on already-published
# limpia-pii-core 0.1.0), then the updated `limpia` crate last.
COUNTRY_CRATES = [
    "limpia-pii-bo",
    "limpia-pii-ec",
    "limpia-pii-py",
    "limpia-pii-uy",
    "limpia-pii-ve",
    "limpia-pii-mx",
    "limpia-pii-gt",
    "limpia-pii-hn",
    "limpia-pii-sv",
    "limpia-pii-ni",
    "limpia-pii-cr",
    "limpia-pii-pa",
    "limpia-pii-cu",
    "limpia-pii-do",
    "limpia-pii-es",
    "limpia-pii-pt",
    "limpia-pii-gq",
    "limpia-pii-ao",
    "limpia-pii-mz",
    "limpia-pii-gw",
    "limpia-pii-cv",
    "limpia-pii-st",
    "limpia-pii-tl",
]

# (crate, version) in publish order
TARGETS = [(name, "0.1.0") for name in COUNTRY_CRATES] + [("limpia", "0.1.3")]

RATE_LIMIT_RE = re.compile(r"try again after ([^.]+? GMT)")
USER_AGENT = "ldlt-limpia-rs-publish-script"


def log(message: str) -> None:
    print(message, flush=True)


def crate_version_published(name: str, version: str) -> bool:
    """Return True iff crates.io already lists this crate version."""
    url = f"https://crates.io/api/v1/crates/{name}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.load(resp)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        raise
    return any(v.get("num") == version for v in data.get("versions", []))


def cargo_publish(name: str, verbose: bool = False) -> tuple[int, str]:
    cmd = ["cargo", "publish", "-p", name]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    output = (proc.stdout + proc.stderr).strip()
    if proc.returncode != 0:
        # Keep the meaningful tail; cargo output is otherwise verbose.
        tail = "\n".join(output.splitlines()[-12:])
        log(f"  cargo publish -p {name} failed (exit {proc.returncode}):\n{tail}")
    elif verbose:
        log(output)
    return proc.returncode, output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--wait",
        action="store_true",
        help="sleep until the crates.io retry time and continue automatically",
    )
    parser.add_argument("--verbose", action="store_true", help="print cargo output")
    args = parser.parse_args()

    # Ensure we are at repo root when invoked via an absolute path.
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    if Path.cwd() != root:
        import os

        os.chdir(root)

    log(f"publish plan: {len(TARGETS)} crates ({len(COUNTRY_CRATES)} country packs + limpia)")

    for name, version in TARGETS:
        if crate_version_published(name, version):
            log(f"SKIP {name} {version} (already published)")
            continue

        while True:
            log(f"PUBLISH {name} {version} ...")
            code, output = cargo_publish(name, verbose=args.verbose)
            if code == 0:
                log(f"PUBLISHED {name} {version}")
                break

            match = RATE_LIMIT_RE.search(output)
            if match:
                when = parsedate_to_datetime(match.group(1))
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                next_time = when.astimezone(timezone.utc)
                now = datetime.now(timezone.utc)
                wait_seconds = max((next_time - now).total_seconds(), 0.0)
                log(
                    f"RATE_LIMITED on {name}; next publish allowed after "
                    f"{next_time.isoformat()} (UTC) / "
                    f"{wait_seconds:.0f}s from now"
                )
                if not args.wait:
                    # Print the remaining plan so the user can schedule the rerun.
                    remaining = []
                    for n, v in TARGETS:
                        if not crate_version_published(n, v):
                            remaining.append(f"{n} {v}")
                    log(f"remaining after this run ({len(remaining)}): {', '.join(remaining)}")
                    return 2
                sleep_for = wait_seconds + 5.0
                log(f"sleeping {sleep_for:.0f}s until retry...")
                time.sleep(max(sleep_for, 5.0))
                continue

            log(f"ERROR publishing {name} (non-rate-limit failure)")
            return 1

    log("DONE all target crate versions are published")
    return 0


if __name__ == "__main__":
    sys.exit(main())
