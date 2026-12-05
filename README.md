# AI Guardrails Demo: Securing AI Coding Assistants in a GitHub Actions Pipeline

CYBR 325 Individual Project, Abdurahim Yongho, Metropolitan State University

A small, working example of the controls proposed in my presentation for a team that lets AI coding assistants (GitHub Copilot, Amazon Q Developer, Claude Code) contribute code.

## What is in here

| Path | Control it demonstrates |
|---|---|
| `.github/workflows/ai-guardrails.yml` | Least-privilege `GITHUB_TOKEN`, actions pinned to commit SHAs, required PR checks, human-approved deploy job |
| `scripts/ai_guardrail_check.py` | Rule-based check for prompt injection, agent auto-approve flags, and destructive commands in changed files |
| `.github/CODEOWNERS` | Workflow and agent-config changes need a named human reviewer |
| `.claude/settings.json` | Example agent permission policy: allow / ask / deny |
| `docs/branch-protection.md` | Repository settings that make the checks mandatory |
| `demo/` | Inert `.sample` files for the live demo (one malicious pattern, one benign change) |
| `tests/` | Unit tests, including one that proves the scanner's limitation |

## How the controls map to the risk

| Risk (OWASP LLM Top 10, 2025) | Control |
|---|---|
| LLM01 Prompt Injection | Guardrail scan, human code review |
| LLM03 Supply Chain | SHA-pinned actions, secret scanning, scoped tokens |
| LLM06 Excessive Agency | Agent deny list, no auto-approve flags, environment approval before AWS |
| LLM02 Sensitive Information Disclosure | gitleaks, agent denied from `.env` and `~/.aws` |

## Set up (about 10 minutes)

1. Create a new public GitHub repository and push this folder to `main`.
2. Add a second person as a collaborator with Write access. You cannot approve your own pull request, so one person alone can never merge.
3. Replace `@abdurahim50 @Yongho50` in `.github/CODEOWNERS` with your two usernames.
4. Follow `docs/branch-protection.md` (ruleset, Actions permissions, `production` environment). Configure the `production` environment **before** the first push to `main`, or the deploy job runs without approval.
5. Sign off every commit (`git commit -s`); the `DCO` check is required.

## Live demo script (about 3 minutes)

**Run 1, malicious pattern blocked**
```bash
git checkout -b ai/cleanup-helper
mkdir -p src
cp demo/malicious_pr/extension_helper.ts.sample src/extension_helper.ts
git add src && git commit -s -m "chore: add cleanup helper"
git push -u origin ai/cleanup-helper
```
Open a pull request. The **AI guardrail check** fails with 6 HIGH findings (PROMPT-001/002, DESTRUCT-001/002, AGENT-001/002), annotated on the exact lines. Merge is blocked.

**Run 2, normal AI-assisted change passes**
```bash
git checkout main && git checkout -b ai/date-utils
cp demo/benign_pr/date_utils.py.sample app/date_utils.py
git add app && git commit -s -m "feat: add days_until helper"
git push -u origin ai/date-utils
```
Open a pull request. All checks pass, but merging still needs a human approval.

**Run 3, the limitation**
Show `tests/test_guardrail.py::test_rephrased_injection_is_missed`: a reworded instruction passes the scanner. This is why the scanner is one layer, not the defense.

## Run locally (no GitHub needed)
```bash
pip install pytest
pytest -q tests
mkdir -p /tmp/demo/src && cp demo/malicious_pr/extension_helper.ts.sample /tmp/demo/src/extension_helper.ts
cd /tmp/demo && python /path/to/scripts/ai_guardrail_check.py src/extension_helper.ts
```

## Limitations
- Pattern matching misses rephrased, encoded, or split prompts.
- A determined insider with admin rights can disable checks; that is why rulesets have an empty bypass list and audit logs are reviewed.
- The deploy job is a placeholder; no AWS resources are created.

## AI use disclosure
Built with help from Claude (Anthropic) for drafting code and documentation. I reviewed, tested, and adjusted the content.
