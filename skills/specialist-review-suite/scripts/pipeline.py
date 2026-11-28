#!/usr/bin/env python3
"""ARTEX offline assessment pipeline: one bounded, reproducible handoff.

Consumes sanitized task evidence already captured by authorized runners.
No network operations, model calls, shell commands or exploit execution.
Produces a unified review plus optional locally generated mutation portfolio.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

SKILLS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SKILLS / "adaptive-payload-engine" / "scripts"))
from portfolio import allocate
from reviewers import review

MAX_EVIDENCE = 4 << 20
MAX_MUTATIONS = 2 << 20


def _load_bounded(path: Path, size: int) -> tuple[dict, str]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("not_a_regular_evidence_file")
    stat = path.stat()
    if stat.st_size < 2 or stat.st_size > size:
        raise ValueError("evidence_size_outside_bounds")
    raw = path.read_bytes()
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("evidence_must_be_object")
    return obj, hashlib.sha256(raw).hexdigest()


def consolidate(source: dict, source_hash: str,
                manifest: dict | None = None, observations: dict | None = None,
                hashes: dict | None = None) -> dict:
    """Offline specialist coordination with explicit absent/failed stages."""
    if not isinstance(source, dict) or not isinstance(source_hash, str):
        raise ValueError("bad_assessment")
    specialists = review(source)
    coverage = {
        "declared_roles": len(source.get("roles_expected", []))
            if isinstance(source.get("roles_expected"), list) else 0,
        "verified_test_sessions": sum(
            x.get("state") == "authenticated" for x in source.get("sessions", [])
            if isinstance(x, dict)) if isinstance(source.get("sessions"), list) else 0,
        "routes_observed": len(source.get("routes", []))
            if isinstance(source.get("routes"), list) else 0,
        "passive_api_observations": len(source.get("api_endpoints", []))
            if isinstance(source.get("api_endpoints"), list) else 0,
        "run_status": source.get("run_status", "unknown"),
    }
    portfolio = None
    if manifest is not None or observations is not None:
        if manifest is None or observations is None:
            raise ValueError("mutation_manifest_and_controls_must_be_supplied_together")
        portfolio = allocate(manifest, observations, batch=12)
    blockers = list(specialists.get("blockers", []))
    gaps = list(specialists.get("gaps", []))
    if coverage["run_status"] != "finished":
        gaps.append("authenticated_browser_run_not_finished")
    if coverage["declared_roles"] > coverage["verified_test_sessions"]:
        gaps.append("authenticated_role_coverage_incomplete")
    if portfolio is None:
        gaps.append("mutation_control_portfolio_not_supplied")
    elif not portfolio["control_quality"]["learning_enabled"]:
        gaps.append("mutation_baseline_or_negative_controls_unstable")
    # Only a finite, bounded metadata summary is emitted. Never combine
    # raw request values, cookies, credentials, or response bodies here.
    output = {
        "schema": 1,
        "pipeline_schema": 2,
        "pipeline": "artex-coordinated-offline-v1",
        "status": "review_needed" if gaps or blockers else "metadata_reviewed",
        "roles_executed": specialists["roles_executed"],
        "results": specialists["results"],
        "coverage": coverage,
        "mutation_portfolio": portfolio,
        "gaps": list(dict.fromkeys(gaps))[:60],
        "blockers": blockers[:40],
        "next_actions": list(dict.fromkeys(gaps + blockers))[:16],
        "inputs_sha256": {"assessment": source_hash, **(hashes or {})},
        "secure_verdict": None,
        "confirmed_vulnerabilities": None,
        "limitations": [
            "Passive endpoint discovery does not prove authorization or impact",
            "Offline review does not execute network probes or verify vulnerabilities",
            "A request counter is not a universal egress enforcement boundary",
            "Human challenges and provider-specific authentication remain operator-mediated",
        ],
    }
    return output


def _save_private(path: Path, output: dict) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("unsafe_output_path")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".artex-pipeline-", suffix=".tmp",
                                dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as dst:
            json.dump(output, dst, sort_keys=True, indent=2)
            dst.write("\n")
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--mutation-manifest", type=Path)
    p.add_argument("--observations", type=Path)
    args = p.parse_args()
    if args.out.resolve() == args.input.resolve():
        p.error("output_cannot_replace_evidence_source")
    try:
        source, digest = _load_bounded(args.input, MAX_EVIDENCE)
        manifest = observations = None
        hashes = {}
        # The ARTEX worker bridge passes only --input and --out. Reuse
        # its exact task/intent-local evidence filenames automatically.
        # Missing one of the pair remains an evidence gap, not a fake score.
        if args.mutation_manifest is None and args.observations is None:
            local_manifest = args.input.parent / "mutation-manifest.json"
            local_observations = args.input.parent / "response-observations.json"
            if local_manifest.exists() and local_observations.exists():
                args.mutation_manifest, args.observations = (
                    local_manifest, local_observations)
        if bool(args.mutation_manifest) != bool(args.observations):
            raise ValueError("paired_mutation_evidence_required")
        if args.mutation_manifest is not None:
            # No user-selected files outside this task's intent directory.
            root = args.input.parent.resolve()
            for path in (args.mutation_manifest, args.observations):
                if path.parent.resolve() != root:
                    raise ValueError("mutation_evidence_outside_intent")
            manifest, hashes["mutation_manifest"] = _load_bounded(
                args.mutation_manifest, MAX_MUTATIONS)
            observations, hashes["observations"] = _load_bounded(
                args.observations, MAX_MUTATIONS)
        result = consolidate(source, digest, manifest, observations, hashes)
        _save_private(args.out, result)
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
        p.error("assessment_pipeline_input_invalid: " + type(exc).__name__)


if __name__ == "__main__":
    main()
