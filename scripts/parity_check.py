#!/usr/bin/env python3
"""Differential Python-vs-Rust parity checks for ldlt-limpia-rs.

Runs both CLIs on identical inputs/options and compares output JSONL, reports,
and gzip behavior byte-for-byte.

Usage:
    python3 scripts/parity_check.py \
      --python-limpia /path/to/upstream/.venv/bin/limpia \
      --rust-limpia target/release/limpia \
      [--with-corpus]

Exit status 0 iff every check matches.
"""

from __future__ import annotations

import argparse
import gzip
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run(cmd: list[str], cwd: Path) -> None:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )


def compare_files(label: str, py_path: Path, rs_path: Path) -> None:
    py = py_path.read_bytes()
    rs = rs_path.read_bytes()
    if py != rs:
        first = next((i for i, (a, b) in enumerate(zip(py, rs)) if a != b), min(len(py), len(rs)))
        raise SystemExit(
            f"MISMATCH {label}: python={len(py)} bytes, rust={len(rs)} bytes, "
            f"first diff at byte {first}"
        )
    print(f"OK {label} ({len(py)} bytes)")


def check_pair(
    label: str,
    py_bin: str,
    rs_bin: str,
    args_for: callable,
    root: Path,
    work: Path,
) -> None:
    py_out = work / f"{label}.py.out"
    rs_out = work / f"{label}.rs.out"
    py_rep = work / f"{label}.py.report.json"
    rs_rep = work / f"{label}.rs.report.json"
    run([py_bin, *args_for(py_out, py_rep)], root)
    run([rs_bin, *args_for(rs_out, rs_rep)], root)
    compare_files(f"{label}: output JSONL", py_out, rs_out)
    compare_files(f"{label}: report JSON", py_rep, rs_rep)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--python-limpia", required=True)
    parser.add_argument("--rust-limpia", required=True)
    parser.add_argument(
        "--with-corpus",
        action="store_true",
        help="also generate the 6,009-doc corpus and compare run/dedup",
    )
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    sample = root / "examples" / "sample_es.jsonl"
    bench = root / "examples" / "benchmark_es.jsonl"

    with tempfile.TemporaryDirectory(prefix="limpia-parity-") as td:
        work = Path(td)

        # 1. Sample run across all bundled configs.
        for lang in ["es", "pt", "es-fineweb2", "pt-fineweb2"]:
            def run_args(out: Path, rep: Path, lang: str = lang) -> list[str]:
                return [
                    "run", str(sample), str(out), "--lang", lang,
                    "--exact-dedup", "--decontam", str(bench), "--pii",
                    "--report", str(rep),
                ]
            check_pair(f"sample-run-{lang}", args.python_limpia, args.rust_limpia, run_args, root, work)

        # 2. Decontamination flag mode.
        def flag_args(out: Path, rep: Path) -> list[str]:
            return [
                "run", str(sample), str(out), "--no-quality",
                "--decontam", str(bench), "--decontam-mode", "flag", "--pii",
                "--report", str(rep),
            ]
        check_pair("sample-flag", args.python_limpia, args.rust_limpia, flag_args, root, work)

        # 3. Dedup on the Python-cleaned sample output.
        py_clean = work / "sample-run-es.py.out"
        def dedup_args(out: Path, rep: Path) -> list[str]:
            return [
                "dedup", str(py_clean), str(out),
                "--threshold", "0.8", "--num-perm", "128", "--report", str(rep),
            ]
        check_pair("sample-dedup", args.python_limpia, args.rust_limpia, dedup_args, root, work)

        # 4. Python-generated gzip input.
        gz_in = work / "sample_es.jsonl.gz"
        with gzip.GzipFile(gz_in, "wb", mtime=12345) as fh:
            fh.write(sample.read_bytes())
        def gzip_args(out: Path, rep: Path) -> list[str]:
            return [
                "run", str(gz_in), str(out), "--lang", "es",
                "--exact-dedup", "--decontam", str(bench), "--pii",
                "--report", str(rep),
            ]
        check_pair("sample-gzip-input", args.python_limpia, args.rust_limpia, gzip_args, root, work)

        if args.with_corpus:
            corpus = work / "corpus.jsonl"
            run([sys.executable, str(root / "scripts" / "gen_eval_corpus.py"), str(corpus)], root)

            def corpus_run_args(out: Path, rep: Path) -> list[str]:
                return [
                    "run", str(corpus), str(out), "--lang", "es",
                    "--exact-dedup", "--pii", "--report", str(rep),
                ]
            check_pair("corpus-run", args.python_limpia, args.rust_limpia, corpus_run_args, root, work)

            def corpus_dedup_args(out: Path, rep: Path) -> list[str]:
                return [
                    "dedup", str(corpus), str(out), "--threshold", "0.8",
                    "--num-perm", "128", "--report", str(rep),
                ]
            check_pair("corpus-dedup", args.python_limpia, args.rust_limpia, corpus_dedup_args, root, work)

    print("ALL PARITY CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
