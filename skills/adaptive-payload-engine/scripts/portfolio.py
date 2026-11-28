#!/usr/bin/env python3
"""Offline mutation-portfolio scheduler and reproducibility reducer.

Consumes an engine manifest and sanitized control/variant response fingerprints.
Uses coverage-aware UCB scoring to choose what *could* be tested next through
ARTEX's existing authorized transport. No network activity or exploit claims.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path


def fingerprint(o: dict) -> tuple:
    return (o.get("status"), o.get("response_sha256"), o.get("content_type"))


def stable(samples: list) -> tuple[bool, tuple | None]:
    valid = [x for x in samples if isinstance(x, dict)]
    if len(valid) < 2:
        return False, None
    keys = [fingerprint(x) for x in valid]
    return len(set(keys)) == 1, keys[0]


def _family(candidate: dict) -> str:
    seq = candidate.get("sequence", [])
    return str(seq[0]) if seq else "none"


def allocate(manifest: dict, observations: dict, *, batch: int = 12) -> dict:
    if not 1 <= batch <= 64:
        raise ValueError("batch outside bounds")
    variants = manifest.get("variants")
    if not isinstance(variants, list):
        raise ValueError("missing manifest variants")
    baseline_good, baseline_fp = stable(observations.get("baseline", []))
    negative_good, _ = stable(observations.get("negative_controls", []))
    usable = baseline_good and negative_good
    results = observations.get("variants", {})
    if not isinstance(results, dict):
        results = {}
    families = defaultdict(lambda: {"attempts": 0, "informative": 0, "untried": []})
    reviewed = []
    for variant in variants[:256]:
        if not isinstance(variant, dict) or not isinstance(variant.get("id"), str):
            continue
        family = _family(variant)
        group = families[family]
        samples = results.get(variant["id"], [])
        if not isinstance(samples, list):
            samples = []
        if len(samples) == 0:
            group["untried"].append(variant)
            continue
        group["attempts"] += 1
        candidate_good, value = stable(samples)
        informative = bool(usable and candidate_good and value != baseline_fp)
        if informative:
            group["informative"] += 1
        reviewed.append({
            "id": variant["id"],
            "family": family,
            "repeatable": candidate_good,
            "controlled_difference": informative,
            "verdict": "requires_independent_impact_review" if informative else "inconclusive",
        })
    total = max(1, sum(x["attempts"] for x in families.values()))
    ranks = []
    for name, data in families.items():
        trials = data["attempts"]
        # Do not learn from unstable baselines/negative controls.
        yield_rate = data["informative"] / trials if usable and trials else 0.0
        explore = math.sqrt(2 * math.log(total + 1) / (trials + 1))
        priority = yield_rate + explore
        ranks.append((priority, name, data))
    ranks.sort(key=lambda x: (-x[0], x[1]))
    # Round-robin across families keeps the chosen batch mechanistically diverse.
    selected = []
    while len(selected) < batch:
        progressed = False
        for _, family, data in ranks:
            if len(selected) >= batch:
                break
            if not data["untried"]:
                continue
            candidate = data["untried"].pop(0)
            selected.append({
                "id": candidate["id"], "family": family,
                "expected_decoder_stages": candidate.get("decoder_stages"),
                "context": candidate.get("context"),
                "has_security_verdict": False,
            })
            progressed = True
        if not progressed:
            break
    # Locally identify the simplest variants sharing a controlled fingerprint.
    grouped = defaultdict(list)
    if usable:
        for variant in variants:
            if not isinstance(variant, dict):
                continue
            obs = results.get(variant.get("id"), [])
            ok, sig = stable(obs) if isinstance(obs, list) else (False, None)
            if ok and sig != baseline_fp:
                grouped[sig].append(variant)
    reduced = []
    for fp, group in grouped.items():
        best = min(group, key=lambda v: (len(str(v.get("encoded", ""))),
                                         len(v.get("sequence", [])), v["id"]))
        reduced.append({
            "representative_id": best["id"],
            "same_fingerprint_variants": len(group),
            "source_sha256": hashlib.sha256(str(fp).encode("utf-8")).hexdigest(),
            "note": "Offline fingerprint grouping, not a minimized exploit or proof of impact",
        })
    return {
        "schema": 1,
        "control_quality": {
            "baseline_repeatable": baseline_good,
            "negative_control_repeatable": negative_good,
            "learning_enabled": usable,
        },
        "families": [
            {"name": name, "attempts": data["attempts"],
             "informative_controlled_differences": data["informative"],
             "pending": len(data["untried"]),
             "priority": round(priority, 5)}
            for priority, name, data in ranks
        ],
        "proposed_next_batch": selected,
        "reviewed": reviewed,
        "equivalence_representatives": reduced,
        "validated_security_findings": 0,
        "note": "A reproducible response difference is a lead, never a vulnerability verdict.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--observations", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--batch", type=int, default=12)
    a = parser.parse_args()
    m = json.loads(a.manifest.read_text("utf-8"))
    o = json.loads(a.observations.read_text("utf-8"))
    result = allocate(m, o, batch=a.batch)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", "utf-8")


if __name__ == "__main__":
    main()
