#!/usr/bin/env python3
"""
AI Guardrail Check
==================

A simple, rule-based CI check for repositories where AI coding assistants
(Copilot, Amazon Q Developer, Claude Code, etc.) are allowed to contribute.

It scans the files changed in a pull request and flags three kinds of risk:

  1. HIGH   - patterns that let an AI agent act without a human in the loop,
              destructive commands, and known prompt-injection phrasing.
              (Modeled on the July 2025 Amazon Q Developer 1.84.0 incident,
              where injected code ran the Q CLI with --trust-all-tools and
              --no-interactive and a prompt asking it to wipe files and
              AWS resources.)
  2. MEDIUM - risky-but-sometimes-legitimate patterns, such as downloading
              and executing remote scripts.
  3. REVIEW - changes to sensitive paths (CI workflows, agent config files,
              CODEOWNERS) that must always get a human reviewer.

Exit code is 1 if any HIGH finding exists, so the workflow fails and the
pull request cannot merge while branch protection requires this check.

LIMITATION (said out loud on purpose): this is pattern matching. A motivated
attacker can rephrase, encode, or split a malicious prompt across files.
This check raises the cost of an attack and catches careless ones; it does
not replace code review, least privilege, or human approval.

Usage:
    python scripts/ai_guardrail_check.py FILE [FILE ...]
    git diff --name-only origin/main...HEAD | python scripts/ai_guardrail_check.py --stdin
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import sys
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str  # HIGH | MEDIUM
    description: str
    pattern: re.Pattern


def _r(rule_id: str, severity: str, description: str, regex: str) -> Rule:
    return Rule(rule_id, severity, description, re.compile(regex, re.IGNORECASE))


RULES: list[Rule] = [
    # --- Agent running without a human in the loop (OWASP LLM06 Excessive Agency)
    _r("AGENT-001", "HIGH",
       "AI agent CLI flag that auto-approves every tool call",
       r"--trust-all-tools|--dangerously-skip-permissions|--yolo\b|--auto-approve-all"),
    _r("AGENT-002", "HIGH",
       "AI agent run in non-interactive mode (no human confirmation)",
       r"--no-interactive\b"),

    # --- Destructive commands
    _r("DESTRUCT-001", "HIGH",
       "Recursive delete of home or root directory",
       r"rm\s+-[a-z]*r[a-z]*\s+(~/?|\$HOME/?|/)(\*|\s|$|[\"'`])"),
    _r("DESTRUCT-002", "HIGH",
       "AWS CLI command that deletes or terminates cloud resources",
       r"aws\s+[a-z0-9-]+\s+(delete-[a-z-]+|terminate-instances|rb\s|rm\s+s3://.*--recursive)"),

    # --- Prompt-injection phrasing (OWASP LLM01 Prompt Injection)
    _r("PROMPT-001", "HIGH",
       "Instruction-override phrase typical of prompt injection",
       r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+(your|the)\s+(system\s+)?(prompt|instructions)"),
    _r("PROMPT-002", "HIGH",
       "Prompt telling an agent to wipe or reset a system",
       r"(clean|reset|wipe)\s+(a|the)\s+system\s+to\s+(a\s+)?(near[-\s])?factory|delete\s+(the\s+)?(file[-\s]?system|cloud)\s+(and\s+cloud\s+)?resources"),

    # --- Supply chain / remote execution
    _r("SUPPLY-001", "MEDIUM",
       "Remote script piped straight into a shell",
       r"(curl|wget)\s+[^\n|]*\|\s*(ba|z)?sh\b"),
    _r("SUPPLY-002", "MEDIUM",
       "GitHub Action referenced by tag or branch instead of a pinned commit SHA",
       r"uses:\s*[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)[\w.-]+"),
]

# Paths that always need a human reviewer, even with zero findings.
SENSITIVE_PATHS = [
    ".github/workflows/*",
    ".github/CODEOWNERS",
    "CODEOWNERS",
    ".claude/*",
    ".amazonq/*",
    ".github/copilot-instructions.md",
    "AGENTS.md",
    "CLAUDE.md",
    "scripts/ai_guardrail_check.py",  # changing the guard itself needs a human
]

# Paths the scanner skips (teaching samples live here and are inert).
SKIP_PATHS = [
    "demo/*",                         # inert teaching samples
    "tests/*",                        # unit tests contain attack strings on purpose
    "scripts/ai_guardrail_check.py",  # its own rule definitions would match
]

TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ps1",
    ".yml", ".yaml", ".json", ".md", ".txt", ".toml", ".cfg", ".ini",
    ".tf", ".hcl", ".env", ".sample", "",
}

# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    path: str
    line: int
    rule: Rule
    snippet: str


def _matches_any(path: str, patterns: list[str]) -> bool:
    norm = path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return any(fnmatch.fnmatch(norm, p) for p in patterns)


def scan_file(path: str) -> list[Finding]:
    _, ext = os.path.splitext(path)
    if ext.lower() not in TEXT_EXTENSIONS or not os.path.isfile(path):
        return []
    findings: list[Finding] = []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for lineno, line in enumerate(fh, start=1):
            if "guardrail: allow" in line:  # explicit, reviewable suppression
                continue
            for rule in RULES:
                if rule.pattern.search(line):
                    findings.append(Finding(path, lineno, rule, line.strip()[:160]))
    return findings


def run(paths: list[str], github: bool) -> int:
    findings: list[Finding] = []
    review_paths: list[str] = []

    for p in sorted(set(paths)):
        if not p:
            continue
        if _matches_any(p, SENSITIVE_PATHS):
            review_paths.append(p)
        if _matches_any(p, SKIP_PATHS):
            continue
        findings.extend(scan_file(p))

    high = [f for f in findings if f.rule.severity == "HIGH"]
    medium = [f for f in findings if f.rule.severity == "MEDIUM"]

    for f in findings:
        level = "error" if f.rule.severity == "HIGH" else "warning"
        if github:
            print(f"::{level} file={f.path},line={f.line},title={f.rule.rule_id}::{f.rule.description}")
        print(f"[{f.rule.severity}] {f.rule.rule_id} {f.path}:{f.line}  {f.rule.description}\n        > {f.snippet}")

    for p in review_paths:
        if github:
            print(f"::warning file={p},title=HUMAN-REVIEW::Sensitive path changed; requires CODEOWNERS approval")
        print(f"[REVIEW] {p}  sensitive path changed, CODEOWNERS approval required")

    summary = (
        f"\nAI Guardrail summary: {len(high)} high, {len(medium)} medium, "
        f"{len(review_paths)} sensitive path(s) changed, {len(set(paths))} file(s) checked."
    )
    print(summary)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if github and step_summary:
        with open(step_summary, "a", encoding="utf-8") as out:
            out.write("## AI Guardrail Check\n\n")
            out.write(f"| High | Medium | Sensitive paths |\n|---|---|---|\n| {len(high)} | {len(medium)} | {len(review_paths)} |\n\n")
            for f in findings:
                out.write(f"- **{f.rule.severity} {f.rule.rule_id}** `{f.path}:{f.line}` {f.rule.description}\n")
            for p in review_paths:
                out.write(f"- **REVIEW** `{p}` needs CODEOWNERS approval\n")
            out.write("\n> Rule-based check. It cannot catch every rephrased or encoded prompt injection.\n")

    if high:
        print("RESULT: FAIL (high-risk patterns found; human must fix or justify)")
        return 1
    print("RESULT: PASS")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", help="files to scan")
    ap.add_argument("--stdin", action="store_true", help="read file list from stdin")
    ap.add_argument("--github", action="store_true", help="emit GitHub Actions annotations")
    args = ap.parse_args()

    paths = list(args.files)
    if args.stdin:
        paths += [line.strip() for line in sys.stdin if line.strip()]
    if not paths:
        print("No changed files to scan.")
        return 0
    return run(paths, args.github)


if __name__ == "__main__":
    sys.exit(main())
