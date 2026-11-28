#!/usr/bin/env python3
"""Bounded, offline-first adapters for opt-in local source analyzers.

No shell, arbitrary command string, remote target, or auto-install. The
operator must use --execute. Tool output is saved privately, not printed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

# Fixed argv templates: no arbitrary command, scanner target or URL interpolated.
TOOLS = {
    "ruff": ("ruff", "check", "--output-format", "json", "."),
    "mypy": ("mypy", "--no-incremental", "."),
    "pylint": ("pylint", "--output-format=json", "."),
    "bandit": ("bandit", "-r", "-f", "json", "."),
    "eslint": ("eslint", "--format", "json", "."),
    "tsc": ("tsc", "--noEmit", "-p", "."),
    "go-vet": ("go", "vet", "./..."),
    "golangci-lint": ("golangci-lint", "run", "--timeout=90s"),
    "yamllint": ("yamllint", "-f", "parsable", "."),
    "codespell": ("codespell", "--quiet-level", "2", "."),
    "git-diff-check": ("git", "diff", "--check"),
    "detect-secrets": ("detect-secrets", "scan", "--all-files"),
    "gitleaks": ("gitleaks", "detect", "--source", ".", "--redact"),
    "hadolint": ("hadolint", "Dockerfile"),
    "shellcheck": ("shellcheck", "-S", "warning"),
    "markdownlint": ("markdownlint", "."),
    "ruff-format": ("ruff", "format", "--check", "."),
    "actionlint": ("actionlint", "-color=false"),
    "staticcheck": ("staticcheck", "./..."),
    "vulture": ("vulture", ".", "--min-confidence", "85"),
    "radon-complexity": ("radon", "cc", "-s", "-a", "."),
    "pyright": ("pyright", "--outputjson"),
    "pytest": ("pytest", "-q", "--disable-warnings", "--maxfail=1"),
}
MAX_STDIO = 128 << 10


def available() -> list[dict]:
    return [
        {"name": name, "executable": command[0],
         "available": shutil.which(command[0]) is not None}
        for name, command in TOOLS.items()
    ]


def planned(name: str, root: Path) -> dict:
    if name not in TOOLS:
        raise ValueError("unknown tool")
    if not root.is_dir() or root.is_symlink():
        raise ValueError("source root must be a real directory")
    argv = list(TOOLS[name])
    if name == "shellcheck":
        files = sorted(str(x.relative_to(root)) for x in root.rglob("*.sh")
                       if x.is_file() and not x.is_symlink())[:120]
        if not files:
            raise ValueError("no shell scripts found")
        argv.extend(files)
    return {"tool": name, "argv": argv, "root": str(root.resolve()),
            "binary_present": shutil.which(argv[0]) is not None}


def execute(name: str, root: Path, out: Path, timeout: int = 60,
            dry_run: bool = True) -> dict:
    if not 1 <= timeout <= 90:
        raise ValueError("timeout outside bounds")
    plan = planned(name, root)
    if dry_run:
        return {**plan, "state": "dry_run", "commands_executed": 0}
    if not plan["binary_present"]:
        return {**plan, "state": "unavailable", "commands_executed": 0}
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    # This prevents common automatic package-manager network access, but it is
    # not an OS-level network sandbox. Use a sandbox for hard guarantees.
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
    env.update({"CI": "true", "GOPROXY": "off", "GOSUMDB": "off",
                "PIP_NO_INDEX": "1", "NO_UPDATE_NOTIFIER": "1"})
    try:
        run = subprocess.run(plan["argv"], cwd=root, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             timeout=timeout, check=False)
        stdout, stderr = run.stdout[:MAX_STDIO], run.stderr[:MAX_STDIO]
        # Only files in private output location may include detailed diagnostics.
        raw = stdout + b"\n--- STDERR ---\n" + stderr
        logfile = out / (name + "-private.log")
        fd = os.open(logfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        return {**plan, "state": "completed", "commands_executed": 1,
                "return_code": run.returncode,
                "output_sha256": hashlib.sha256(raw).hexdigest(),
                "output_bytes": len(raw),
                "truncated": len(run.stdout) > MAX_STDIO or len(run.stderr) > MAX_STDIO,
                "private_log": str(logfile)}
    except subprocess.TimeoutExpired:
        return {**plan, "state": "timeout", "commands_executed": 1}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--list", action="store_true")
    p.add_argument("--tool", choices=sorted(TOOLS))
    p.add_argument("--root", type=Path, default=Path("."))
    p.add_argument("--out", type=Path, default=Path("tool-evidence"))
    p.add_argument("--timeout", type=int, default=60)
    p.add_argument("--execute", action="store_true",
                   help="required to run a tool instead of dry run")
    args = p.parse_args()
    if args.list:
        print(json.dumps({"tools": available()}, indent=2))
        return
    if not args.tool:
        p.error("--tool required without --list")
    result = execute(args.tool, args.root, args.out, args.timeout,
                     dry_run=not args.execute)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
