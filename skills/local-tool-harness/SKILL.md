---
name: local-tool-harness
description: Safely list and optionally run 23 fixed offline source-analysis adapters on the current authorized repository.
allowed-tools: Bash(python3:*)
---

# Local Tool Harness

Fixed-command allowlist for optional tools: ruff, mypy, pylint, bandit, ESLint, TypeScript compiler, go vet, golangci-lint, yamllint, codespell, git diff --check, detect-secrets, gitleaks, hadolint, shellcheck markdownlint, ruff-format, actionlint, staticcheck, vulture, radon-complexity, pyright and pytest. The tools are **not bundled or installed** by this skill.

\`\`\`bash
python3 skills/local-tool-harness/scripts/harness.py --list
python3 skills/local-tool-harness/scripts/harness.py --tool ruff --root . --out tool-evidence
python3 skills/local-tool-harness/scripts/harness.py --tool ruff --root . --out tool-evidence --execute
\`\`\`

Without --execute, this is a dry run. Execution is bounded to 90 seconds with no shell and fixed argv templates. Diagnostics are stored in a private file with a SHA-256 reference rather than printed to chat. Run untrusted analyzers in a separate OS/container network sandbox if hard network isolation is required; env flags alone are not such a sandbox. No remote target scanning is performed.

Use results as leads, not proof of exploitation. Never include private findings or credentials in a public repository.
