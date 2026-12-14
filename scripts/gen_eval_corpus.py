#!/usr/bin/env python3
"""Generate the seeded synthetic Spanish evaluation corpus used in BENCHMARKS.md.

Usage:
    python3 scripts/gen_eval_corpus.py [/tmp/limpia-eval/corpus.jsonl]

The corpus starts with the nine fictional documents in examples/sample_es.jsonl
and appends 6,000 perturbed variants drawn with Python's random.Random(0) so
benchmark runs can be reproduced on any machine.
"""

from __future__ import annotations

import json
import pathlib
import random
import sys


WORDS = "la municipalidad anunció ayer construcción nueva red agua potable sectores rurales comuna proyecto beneficiará familias camiones aljibe verano alcaldesa obras marzo año vecinos noticia municipio claridad cortes tránsito trabajos camino principal gobierno región salud educación escuela estudiantes profesores".split()


def main() -> None:
    root = pathlib.Path(__file__).resolve().parent.parent
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/limpia-eval/corpus.jsonl")
    sample = root / "examples" / "sample_es.jsonl"
    src = [json.loads(line) for line in sample.read_text(encoding="utf-8").splitlines() if line.strip()]
    rng = random.Random(0)
    docs = list(src)
    for i in range(6000):
        base = dict(rng.choice(src[:-1]))
        ws = base["text"].split()
        if rng.random() < 0.6:
            for _ in range(rng.randint(1, 8)):
                op = rng.choice(["sub", "del", "ins"])
                if not ws:
                    break
                j = rng.randrange(len(ws))
                if op == "sub":
                    ws[j] = rng.choice(WORDS)
                elif op == "del":
                    ws.pop(j)
                else:
                    ws.insert(j, rng.choice(WORDS))
        elif rng.random() < 0.3:
            ws = [rng.choice(WORDS) for _ in range(len(ws))]
        base["text"] = " ".join(ws)
        base["id"] = f"doc-{i}"
        docs.append(base)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for doc in docs:
            fh.write(json.dumps(doc, ensure_ascii=False) + "\n")
    print(f"wrote {len(docs)} documents ({out.stat().st_size} bytes) to {out}")


if __name__ == "__main__":
    main()
