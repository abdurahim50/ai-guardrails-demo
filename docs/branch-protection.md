# Repository Settings Checklist

The workflow only protects `main` if GitHub is told to enforce it. Configure these once,
**before the workflow first runs on `main`** (see "Lessons from setting up this repo" below).

## 0. People
You need at least **two** people with write access. GitHub does not let anyone approve
their own pull request, so a solo owner with "Required approvals: 1" can never merge.

- Add a second account as a collaborator with **Write** (not Admin) permission
- List both accounts in `.github/CODEOWNERS`, so the author of a change is never the
  only person who can approve it

## 1. Branch ruleset for `main`
Settings > Rules > Rulesets > New branch ruleset, target `main`:

- Restrict deletions and block force pushes
- Require a pull request before merging
  - Required approvals: 1
  - Dismiss stale approvals when new commits are pushed
  - Require review from Code Owners
  - Require approval of the most recent push (the person or bot who pushed cannot approve their own change)
- Require status checks to pass, each pinned to the app that reports it, so nothing else
  can post a fake "success" under the same name:
  - `AI guardrail check (prompt injection / excessive agency)` (GitHub Actions)
  - `Secret scan (gitleaks)` (GitHub Actions)
  - `Static analysis (Bandit)` (GitHub Actions)
  - `Guardrail unit tests` (GitHub Actions)
  - `DCO` (DCO app; every commit needs a `Signed-off-by:` line, so use `git commit -s`)
- Bypass list: empty (admins follow the same rules)

## 2. Actions settings
Settings > Actions > General:

- Workflow permissions: **Read repository contents and packages permissions**
- Do **not** allow GitHub Actions to create or approve pull requests
- Require approval for workflows from outside collaborators

## 3. Production environment (human approval gate)
Settings > Environments > New environment `production`:

- Required reviewers: both people from step 0 (not the AI tool's account)
- **Prevent self-review**: on. Whoever merged (and so started the deploy) cannot approve
  it; the other person must.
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

## Lessons from setting up this repo
1. **An unconfigured gate fails open.** The first push to `main` ran the "human approval
   required" deploy job with no approval. GitHub created the `production` environment
   automatically, with zero protection rules, the first time a job referenced it. Writing
   `environment: production` in a workflow does not create a gate; configuring it does.
2. **An unenforced rule gets skipped.** The first pull request was merged without a review
   because the ruleset did not exist yet. Process alone did not stop it; the ruleset does.
