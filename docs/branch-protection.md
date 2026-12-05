# Repository Settings Checklist

The workflow only protects `main` if GitHub is told to enforce it. Configure these once.

## 1. Branch ruleset for `main`
Settings > Rules > Rulesets > New branch ruleset, target `main`:

- Restrict deletions and block force pushes
- Require a pull request before merging
  - Required approvals: 1
  - Dismiss stale approvals when new commits are pushed
  - Require review from Code Owners
  - Require approval of the most recent push (the person or bot who pushed cannot approve their own change)
- Require status checks to pass:
  - `AI guardrail check (prompt injection / excessive agency)`
  - `Secret scan (gitleaks)`
  - `Static analysis (Bandit)`
  - `Guardrail unit tests`
- Bypass list: empty (admins follow the same rules)

## 2. Actions settings
Settings > Actions > General:

- Workflow permissions: **Read repository contents and packages permissions**
- Do **not** allow GitHub Actions to create or approve pull requests
- Require approval for workflows from outside collaborators

## 3. Production environment (human approval gate)
Settings > Environments > New environment `production`:

- Required reviewers: at least one person (not the AI tool's account)
- Deployment branches: `main` only
- AWS access through OIDC and an IAM role scoped to this app only (no stored access keys)

## 4. Tokens given to AI tools and automation
- Use fine-grained tokens limited to one repository and the minimum permissions
- Set an expiration date; rotate on a schedule
- Never give an AI agent a token that can push to `main` or publish releases
  (the Amazon Q 1.84.0 incident started with an over-scoped GitHub token in a build configuration)

## 5. Logging
- Keep the audit log (Organization settings > Audit log) and Actions run logs
- Review who approved each production deployment
