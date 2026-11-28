#!/usr/bin/env python3
"""Offline adaptive input-variation engine.

Generates bounded, reproducible variations of operator-supplied canary inputs.
No network operations, exploit seeds, shell execution or vulnerability claims.
The transform trace records exactly which decoder stages are required.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import random
import statistics
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, quote_plus, unquote, unquote_plus

VERSION = "1.0"
MAX_INPUT = 512
MAX_CANDIDATES = 256
MAX_DEPTH = 3
CONTEXTS = {
    "url-query", "url-path", "form", "json-string", "graphql-string",
    "javascript-string", "html-attribute", "xml-attribute",
    "http-header", "unicode-text", "multipart-name"
}


def pct_all(s: str) -> str:
    return "".join(f"%{b:02X}" for b in s.encode("utf-8"))


def pct_case(s: str) -> str:
    # Case change only applies to existing escapes; does not invent a decoder.
    import re
    return re.sub(r"%[0-9A-Fa-f]{2}", lambda m: m.group().lower(), s)


def html_numeric(s: str) -> str:
    return "".join(f"&#x{ord(ch):X};" for ch in s)


def html_decimal(s: str) -> str:
    return "".join(f"&#{ord(ch)};" for ch in s)


def json_escapes(s: str) -> str:
    return '"' + "".join(
        f"\\u{ord(c):04x}" if ord(c) <= 0xffff else c
        for c in s
    ).replace('"', '\\"') + '"'


def json_literal(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def json_slash_escaped(s: str) -> str:
    # JSON permits escaping a slash in any quoted string, unlike a claim
    # that the target parses a nonstandard representation.
    return json.dumps(s, ensure_ascii=False).replace("/", "\\/")


def json_del_escaped(s: str) -> str:
    return json.dumps(s, ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e")


def percent_lower(s: str) -> str:
    return pct_all(s).lower()


def xml_decimal_quoted(s: str) -> str:
    return '"' + html_decimal(s) + '"'


def json_ascii(s: str) -> str:
    return json.dumps(s, ensure_ascii=True)


def xml_escaped(s: str) -> str:
    return '"' + html.escape(s, quote=True) + '"'


def xml_numeric(s: str) -> str:
    return '"' + html_numeric(s) + '"'


def xml_decode(s: str) -> str:
    if len(s) < 2 or s[0] != '"' or s[-1] != '"':
        return "\0"
    return html.unescape(s[1:-1])


def header_decode(s: str) -> str:
    return s.strip(" \t")


@dataclass(frozen=True)
class Step:
    name: str
    context: tuple[str, ...]
    encode: object
    decode: object


STEPS = (
    Step("percent-all", ("url-query", "url-path", "multipart-name"), pct_all, unquote),
    Step("percent-lower-utf8", ("url-query", "url-path", "form", "multipart-name"), percent_lower, unquote),
    Step("percent-conservative", ("url-query", "url-path"), lambda s: quote(s, safe="-._~"), unquote),
    Step("percent-of-percent", ("url-query", "url-path"), lambda s: s.replace("%", "%25"), unquote),
    Step("form-encoded", ("url-query", "form"), lambda s: quote_plus(s, safe=""), unquote_plus),
    Step("form-all", ("form",), lambda s: pct_all(s).replace("%20", "+"), unquote_plus),
    Step("json-ascii", ("json-string", "graphql-string", "javascript-string"), json_ascii, json.loads),
    Step("json-literal", ("json-string", "graphql-string", "javascript-string"), json_literal, json.loads),
    Step("json-escaped-slashes", ("json-string", "graphql-string", "javascript-string"), json_slash_escaped, json.loads),
    Step("json-escaped-angle", ("json-string", "javascript-string"), json_del_escaped, json.loads),
    Step("json-unicode", ("json-string", "javascript-string"), json_escapes, json.loads),
    Step("html-numeric", ("html-attribute",), lambda s: '"' + html_numeric(s) + '"', xml_decode),
    Step("html-decimal", ("html-attribute",), lambda s: '"' + html_decimal(s) + '"', xml_decode),
    Step("xml-escaped", ("xml-attribute",), xml_escaped, xml_decode),
    Step("xml-numeric", ("xml-attribute",), xml_numeric, xml_decode),
    Step("xml-decimal", ("xml-attribute",), xml_decimal_quoted, xml_decode),
    Step("html-escaped", ("html-attribute",), xml_escaped, xml_decode),
    Step("unicode-nfd", ("unicode-text", "http-header"), lambda s: unicodedata.normalize("NFD", s), lambda s: s),
    Step("unicode-nfc", ("unicode-text",), lambda s: unicodedata.normalize("NFC", s), lambda s: s),
    Step("unicode-nfkd", ("unicode-text",), lambda s: unicodedata.normalize("NFKD", s), lambda s: s),
    Step("unicode-nfkc", ("unicode-text",), lambda s: unicodedata.normalize("NFKC", s), lambda s: s),
    Step("header-ows-before", ("http-header",), lambda s: " " + s, header_decode),
    Step("header-ows-after", ("http-header",), lambda s: s + "\t", header_decode),
)


def decode_chain(value: str, steps: list[str]) -> str | None:
    by_name = {s.name: s for s in STEPS}
    try:
        for name in reversed(steps):
            value = by_name[name].decode(value)
        return value
    except (ValueError, UnicodeError, json.JSONDecodeError, TypeError):
        return None


def candidates(seed: str, context: str, *, limit: int = 96,
               depth: int = 2, rng_seed: int = 0) -> list[dict]:
    if context not in CONTEXTS:
        raise ValueError("unsupported context")
    if not 1 <= len(seed) <= MAX_INPUT:
        raise ValueError("input size outside bounds")
    if not 1 <= limit <= MAX_CANDIDATES or not 1 <= depth <= MAX_DEPTH:
        raise ValueError("candidate/depth bounds exceeded")
    allowed = [op for op in STEPS if context in op.context]
    queue = [(seed, [])]
    seen = {seed}
    out = []
    randomizer = random.Random(rng_seed)
    while queue and len(out) < limit:
        value, history = queue.pop(0)
        if len(history) >= depth:
            continue
        ordered = list(allowed)
        randomizer.shuffle(ordered)
        for op in ordered:
            if len(out) >= limit:
                break
            try:
                modified = op.encode(value)
            except (UnicodeError, ValueError):
                continue
            if modified == value or modified in seen or len(modified) > MAX_INPUT * 16:
                continue
            seen.add(modified)
            chain = history + [op.name]
            observed = decode_chain(modified, chain)
            try:
                single = op.decode(modified)
            except (ValueError, TypeError):
                single = None
            record = {
                "id": hashlib.sha256((context + "\0" + modified).encode("utf-8")).hexdigest()[:20],
                "context": context,
                "encoded": modified,
                "sequence": chain,
                "decoder_stages": len(chain),
                "local_roundtrip_exact": observed == seed,
                "single_stage_matches_seed": single == seed,
                "is_security_finding": False,
            }
            out.append(record)
            queue.append((modified, chain))
    return out


def manifest(seed: str, context: str, *, limit: int = 96,
             depth: int = 2, rng_seed: int = 0) -> dict:
    return {
        "schema": 1,
        "generator_version": VERSION,
        "source_sha256": hashlib.sha256(seed.encode("utf-8")).hexdigest(),
        "context": context,
        "seed": rng_seed,
        "notes": [
            "Local encoder/decoder checks do not establish remote parser behavior",
            "Unexpected server responses do not establish a vulnerability",
            "Only run network tests in explicitly authorized scope",
        ],
        "variants": candidates(seed, context, limit=limit, depth=depth, rng_seed=rng_seed),
    }


def _fingerprint(sample: dict) -> tuple:
    # No response body or request secret is needed for offline ranking.
    return (sample.get("status"), sample.get("response_sha256"),
            sample.get("content_type"))


def score_observations(report: dict, feedback: dict) -> dict:
    """Rank reproducible *differences*, never vulnerability success.

    feedback: {"baseline": [{status, response_sha256, content_type, latency_ms}...],
               "variants": {"variant-id": [same shape]}}
    """
    baseline = feedback.get("baseline", [])
    baseline_fp = [_fingerprint(x) for x in baseline]
    control_stable = len(baseline_fp) >= 2 and len(set(baseline_fp)) == 1
    ranks = []
    for variant in report.get("variants", []):
        observations = feedback.get("variants", {}).get(variant["id"], [])
        checks = [_fingerprint(x) for x in observations]
        repeatable = len(checks) >= 2 and len(set(checks)) == 1
        distinct = bool(control_stable and repeatable and checks[0] != baseline_fp[0])
        latency = [
            x.get("latency_ms", 0) for x in observations
            if isinstance(x.get("latency_ms"), (float, int))
        ]
        # Timing is only metadata; never declare time-based vulnerabilities.
        rank_score = (3 if distinct else 0) + (1 if repeatable else 0) + (
            0.2 if variant.get("local_roundtrip_exact") else 0
        )
        ranks.append({
            "id": variant["id"],
            "score": round(rank_score, 2),
            "repeatable": repeatable,
            "baseline_stable": control_stable,
            "reproducible_difference": distinct,
            "median_latency_ms": statistics.median(latency) if latency else None,
            "verdict": "needs_independent_review" if distinct else "inconclusive",
        })
    ranks.sort(key=lambda v: (-v["score"], v["id"]))
    return {
        "schema": 1, "control_stable": control_stable,
        "ranked_variants": ranks,
        "confirmed_vulnerabilities": 0,
        "note": "A response difference is not proof of filter bypass, exploitability, or security impact.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate", help="generate local canary variants")
    gen.add_argument("--seed", default="ARTEX_CANARY_123")
    gen.add_argument("--context", choices=sorted(CONTEXTS), required=True)
    gen.add_argument("--limit", type=int, default=96)
    gen.add_argument("--depth", type=int, default=2)
    gen.add_argument("--rng-seed", type=int, default=0)
    gen.add_argument("--out", type=Path, required=True)
    rank = sub.add_parser("rank", help="rank already collected response metadata")
    rank.add_argument("--manifest", type=Path, required=True)
    rank.add_argument("--feedback", type=Path, required=True)
    rank.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "generate":
        result = manifest(args.seed, args.context, limit=args.limit,
                          depth=args.depth, rng_seed=args.rng_seed)
    else:
        result = score_observations(
            json.loads(args.manifest.read_text("utf-8")),
            json.loads(args.feedback.read_text("utf-8")),
        )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", "utf-8")


if __name__ == "__main__":
    main()
