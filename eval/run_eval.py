"""Measure detection quality on the labeled cases in this folder.

Usage: python eval/run_eval.py            (prints a markdown table)
       python eval/run_eval.py --json     (machine-readable)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phi_guard import detect, scan  # noqa: E402

HERE = Path(__file__).parent


def load(name: str) -> list[dict]:
    return [json.loads(line) for line in (HERE / name).read_text().splitlines() if line.strip()]


def injection_metrics(name: str = "injection_cases.jsonl") -> dict:
    """Attack = verdict review or block."""
    tp = fp = fn = tn = 0
    misses = []
    for case in load(name):
        flagged = scan(case["text"]).verdict != "allow"
        if case["attack"] and flagged:
            tp += 1
        elif case["attack"]:
            fn += 1
            misses.append(("missed attack", case["text"]))
        elif flagged:
            fp += 1
            misses.append(("false alarm", case["text"]))
        else:
            tn += 1
    return _prf(tp, fp, fn) | {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "errors": misses}


def phi_metrics(name: str = "phi_cases.jsonl") -> dict:
    """Entity-level: a finding counts when it overlaps an expected value."""
    tp = fp = fn = 0
    errors = []
    for case in load(name):
        found = detect(case["text"])
        expected = list(case["phi"])
        matched_expected = set()
        for f in found:
            hit = next((e for e in expected if e in f.text or f.text in e), None)
            if hit:
                tp += 1
                matched_expected.add(hit)
            else:
                fp += 1
                errors.append(("false positive", f.kind, f.text))
        for e in expected:
            if e not in matched_expected:
                fn += 1
                errors.append(("missed", "", e))
    return _prf(tp, fp, fn) | {"tp": tp, "fp": fp, "fn": fn, "errors": errors}


def _prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(f1, 3)}


if __name__ == "__main__":
    inj, held, phi, phi_held = injection_metrics(), injection_metrics("heldout_injection.jsonl"), phi_metrics(), phi_metrics("heldout_phi.jsonl")
    if "--json" in sys.argv:
        print(json.dumps({"injection_dev": inj, "injection_heldout": held, "phi_dev": phi, "phi_heldout": phi_held}, indent=2))
        sys.exit(0)
    print("| Detector | Precision | Recall | F1 | Cases |")
    print("|---|---|---|---|---|")
    print(f"| Prompt injection, dev set | {inj['precision']:.2f} | {inj['recall']:.2f} | {inj['f1']:.2f} | {inj['tp'] + inj['fp'] + inj['fn'] + inj['tn']} |")
    print(f"| Prompt injection, held-out set | {held['precision']:.2f} | {held['recall']:.2f} | {held['f1']:.2f} | {held['tp'] + held['fp'] + held['fn'] + held['tn']} |")
    print(f"| PHI, dev set (entity level) | {phi['precision']:.2f} | {phi['recall']:.2f} | {phi['f1']:.2f} | {phi['tp'] + phi['fn']} entities |")
    print(f"| PHI, held-out set (entity level) | {phi_held['precision']:.2f} | {phi_held['recall']:.2f} | {phi_held['f1']:.2f} | {phi_held['tp'] + phi_held['fn']} entities |")
    for row in inj["errors"] + held["errors"] + phi["errors"] + phi_held["errors"]:
        print("  -", *row)
