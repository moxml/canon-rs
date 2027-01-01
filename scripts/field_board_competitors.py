#!/usr/bin/env python3
"""Same-run field-board competitor baselines for the canon-rs bench harness.

Usage: python3 scripts/field_board_competitors.py <lane> <document-path>

Lanes: jcs, canonicaljson, cbor2, jsonl (the exact expressions the canon
field board runs in scripts/competitor_bench.rb). Every lane is timed
with process CPU time (time.process_time, best of consecutive samples),
matching the Rust harness's CLOCK_PROCESS_CPUTIME_ID methodology.

Prints one tab-separated line: lane, best_ms, output_bytes, check.
Exits 3 when the required Python package is not installed.
"""

import hashlib
import json
import sys
import time

MIN_SAMPLES = 3
MAX_SAMPLES = 9
BUDGET_SECONDS = 1.2


def best_cpu_seconds(fn):
    fn()  # warm-up
    best = None
    total = 0.0
    samples = 0
    while samples < MAX_SAMPLES and (samples < MIN_SAMPLES or total < BUDGET_SECONDS):
        start = time.process_time()
        fn()
        elapsed = time.process_time() - start
        best = elapsed if best is None else min(best, elapsed)
        total += elapsed
        samples += 1
    return best


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: field_board_competitors.py <lane> <document-path>")
    lane, path = sys.argv[1], sys.argv[2]
    try:
        if lane == "jcs":
            import jcs

            text = open(path, encoding="utf-8").read()

            def run():
                return jcs.canonicalize(json.loads(text))
        elif lane == "canonicaljson":
            import canonicaljson

            text = open(path, encoding="utf-8").read()

            def run():
                return canonicaljson.encode_canonical_json(json.loads(text))
        elif lane == "cbor2":
            import cbor2

            data = open(path, "rb").read()

            def run():
                return cbor2.dumps(cbor2.loads(data), canonical=True)
        elif lane == "jsonl":
            text = open(path, encoding="utf-8").read()

            def run():
                return "\n".join(
                    json.dumps(json.loads(line), sort_keys=True, separators=(",", ":"))
                    for line in text.splitlines()
                )
        else:
            sys.exit(f"unknown lane: {lane}")
    except ImportError as error:
        sys.stderr.write(f"{error}\n")
        sys.exit(3)

    output = run()
    output_bytes = output if isinstance(output, bytes) else output.encode("utf-8")
    best = best_cpu_seconds(run)
    check = hashlib.sha256(output_bytes).hexdigest()[:16]
    sys.stdout.write(
        f"{lane}\t{best * 1000:.6f}\t{len(output_bytes)}\t{check}\n"
    )


if __name__ == "__main__":
    main()
