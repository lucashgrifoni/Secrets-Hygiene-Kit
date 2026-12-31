# Repository CI and required checks

The repository uses five supplied workflow templates as its baseline. Their
jobs are adapted to this Python CLI; the CLI does not run scanners for its users.
Every pull request runs quality, security, documentation and repository posture
checks without path filters.

## Template mapping

| Supplied template | Repository configuration | Adaptation |
| --- | --- | --- |
| `github-ci-cd.yml` | `.github/workflows/ci.yml` | pytest, distribution and installation checks cover Linux/Windows/macOS with Python 3.12/3.13/3.14/3.15. Ruff runs on Linux and the Action on Linux and Windows, both with Python 3.12; an actual OPA job checks the packaged policy. |
| `security-ci-cd.yml` | `.github/workflows/security-ci-cd.yml` | Semgrep and Python CodeQL cover SAST; pip-audit and Trivy cover resolved dependencies; Gitleaks and Trivy cover secrets; zizmor and actionlint cover Actions. |
| `scorecard.yml` | `.github/workflows/scorecard.yml` | Posture analysis and policy checks run on PRs with repository contents access. Authenticated publication runs only from the default branch or repository events. |
| `deploy-github-pages.yml` | `.github/workflows/deploy-github-pages.yml` | MkDocs builds the existing CLI documentation. Deployment uses the protected `github-pages` environment on main. |
| `dependabot.yml` | `.github/dependabot.yml` | Weekly updates cover Actions, also those in the packaged starter workflow, Python project dependencies and the locked CI packages. No automatic merge. |

Snyk Code and Open Source jobs require a Snyk account and token. This repository
does not have that credential, so the adapted pipeline uses Semgrep/CodeQL and
pip-audit/Trivy for those categories. It does not claim that Snyk ran.

There are no Terraform, Kubernetes, Docker or other infrastructure manifests in
the project. KICS and Trivy IaC jobs would therefore provide no applicable
infrastructure coverage. The adapted pipeline audits the actual GitHub Actions
configuration with zizmor. Adding infrastructure requires adding its scanner
targets and required gates in the same PR.

## Blocking policy

- Semgrep blocks WARNING and ERROR findings and scan/configuration errors.
- CodeQL uses Python's security-extended suite and reports the whole code in a pull
  request too, not only the lines that it changes. A separate SARIF gate blocks
  security scores of 4.0 or higher, and warnings/errors without a security score.
  Uploading SARIF alone does not satisfy this gate.
- pip-audit and Trivy read every package in `requirements/`, also those that Linux does
  not install. pip-audit blocks reported advisories and collection failures. Trivy blocks
  MEDIUM, HIGH, CRITICAL and UNKNOWN severities, including advisories with no
  available fix. Its inventory must contain resolved packages.
- Gitleaks examines all branches and tags with complete Git history. Trivy examines the source tree.
  Reports with actual secret matches stay out of uploaded artifacts; Gitleaks
  redacts values and Trivy publishes only counts and rule identifiers.
- zizmor blocks medium and higher findings; actionlint blocks invalid workflows.
- Scorecard requires 10/10 for Dangerous-Workflow, Token-Permissions,
  Binary-Artifacts and Security-Policy. License must score at least 9;
  the contributor suite also checks the unchanged Apache-2.0 license text and
  project declaration. Offline Scorecard analysis cannot verify the license's
  OSI/FSF classification, so a 9 is not treated as an unknown project license. The full report also records
  other checks; passing this policy does not mean every Scorecard check is 10/10.
  Classic branch protection is verified through the repository API because
  Scorecard's limited token may not observe that configuration.
- Documentation builds fail on warnings.

`Security checks`, `Scorecard checks` and the existing `Release checks` reject
failed, cancelled and unexpectedly skipped dependencies. Expected skips are
limited to operations that do not apply to an event: PR dependency review on
push, trusted publication on fork/contributor PRs, and main-only provenance or
deployment on PRs. Scanners and documentation builds run on every PR.

Required check names are bound to the GitHub Actions app. Main requires an
up-to-date branch and passing checks; administrators are subject to protection.
Individual security gates, the aggregate gates and `Documentation build` are
required. Publishing artifacts, an absent job or a green workflow with skipped
scanning is insufficient.

The CLI matrix has twelve OS/Python combinations. Additional Action cases distinguish
an optional absent default waiver from an explicitly selected absent file, and one
reads a report captured from Betterleaks 2.x.
The `OPA policy contract` job verifies allow, deny, compilation failure and
undefined decisions with a checksum-verified OPA 1.21.1 binary. `Release checks`
requires that job to succeed.

## Reproducibility and credentials

Actions are pinned to full commit SHAs. Gitleaks 8.30.1, Trivy 0.75.0 and
actionlint 1.7.12 archives are checked against their recorded SHA-256 before
execution. Semgrep is pinned to 1.190.0; the versions of zizmor, pip-audit and
MkDocs are in `requirements/`. Semgrep's registry rules and vulnerability
databases are fetched at run time and can change; each run preserves its reports.

CI installs Python packages from the files in `requirements/`. They record the
version and SHA-256 of every package, including indirect dependencies, and pip
refuses anything else or a package that would have to be built. The checkout is
installed by itself and built with the locked setuptools. The composite Action installs
`requirements/action.txt` in the same way in the workflows that call it, so a fix in one
of these packages reaches the callers with the next secguard release. Two installs are
not locked:

- Semgrep has a fixed version, but its dependencies do not. Semgrep 1.190.0 still
  requires `mcp` 1.29.0 and `wcmatch` 8, which have published advisories and no fix
  that it accepts. A lock file would record those versions, and this repository keeps
  no exception for known vulnerabilities.
- The clean installation checks download build and runtime dependencies, as a user's
  installation does.

The job that makes the release files runs none of these. It resolves the runtime
dependencies with a pip dry run, which reads the metadata of wheels and runs no package.
The CLI matrix then installs the files and runs them. Provenance selects the files by
artifact ID, because any job of a run can replace an artifact by name.

Scan jobs receive permission to read repository contents. SARIF publication has a separate write
permission and consumes artifacts from the same run. PR publication is restricted
to the repository owner's same-repository PRs. Scorecard publication uses OIDC;
Pages deployment receives Pages/OIDC permissions only on main. No
`pull_request_target` workflow executes contributor code.

Runner hardening currently audits egress. This setting records connections; it
does not enforce a network allowlist. Findings and scanner failures still block
the required security gates.

## Two historical false positives

`.gitleaksignore` contains two exact fingerprints from commit
`9a9e368d967cb1a8fdce55045b22dc736600bdf7`, file
`tests/fixtures/detect-secrets-baseline.json`, lines 16 and 26. Both are 40-character
SHA-1 `hashed_secret` fields from a constructed detect-secrets baseline, not
provider credentials. The exception binds the original commit, path, rule and
line; it does not ignore the fixture directory or new secrets in that file.

No vulnerability baseline, unfixed-CVE exclusion or broad secrets-directory
exclusion is used. A scanner failure is a failed check.

## Contributor validation and maintenance

See the [contributor guide](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/main/CONTRIBUTING.md) for the environment setup and validation procedure.

The CI uploads security JSON/SARIF, CycloneDX inventory and complete Scorecard
reports. Artifact retention is 14 days for these runs. The distribution workflow
keeps its existing clean-installation checks and trusted-main provenance.

Changes to scanners, exceptions, thresholds or required-check names need
verification in a protected PR. Reverts also use a protected PR. Update branch
protection when a required job is deliberately renamed so that a missing check
cannot be mistaken for a successful check.

References:
[GitHub required checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches),
[Scorecard action](https://github.com/ossf/scorecard-action),
[Semgrep CLI](https://docs.semgrep.dev/cli-reference),
[Trivy](https://trivy.dev/docs/latest/),
[zizmor](https://docs.zizmor.sh/),
[Pages workflows](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages).
