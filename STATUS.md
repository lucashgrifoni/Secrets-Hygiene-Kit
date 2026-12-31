# Project status

Snapshot: 2026-12-31. Release line: 1.1.

Version 1.1.1 refuses waiver and rules files that a review can misread, closes other
ways to pass the gate unnoticed and locks the packages that the Action installs.

Version 1.1.0 reads Betterleaks 2.x reports, prepares every export before it changes
a file, and adds optional completion markers and optional caller-prose
minimization. It pins the source of the experimental Hub bridge, improves its
recovery and supports Python 3.15. See the [changelog](CHANGELOG.md).

The project remains a report-processing CLI: normalization, classification,
combined findings, expiring waivers, build decisions, evidence output and
provider response checklists.

The [stable 1.x contract](docs/compatibility.md), defined by 1.0.0, sets schema
evolution and deprecation rules, supported environments and migration. Existing
commands, defaults and document schema identifiers are retained in 1.1.1.
Generated CI starters reference the 1.1.1 release. The optional Hub Python
bridge remains experimental; its remediation file exchange remains stable.

The 0.5.0 increment introduced canonical input, Betterleaks 1.x, output collision
preflight, explicit waiver-file requirements and file exports for OPA and
DefectDojo. Earlier PR publication and Remediation Hub features remain available.
The [changelog](CHANGELOG.md) records compatibility changes. Detector corpus
captures and the recorded CLI demonstration describe their historical versions;
they are not fresh execution evidence for a different release candidate.

Distribution uses versioned GitHub Release wheels and source archives. PR posting
requires explicit trusted-repository configuration. Hub writes require an explicit
database and --apply; tracker payloads are a preview. Provider mutation, PyPI,
Jira, ServiceNow, hosted services and a vault remain outside the product scope.

Release validation is recorded by the repository's required release check.
See [CHANGELOG.md](CHANGELOG.md), the [release list](https://github.com/lucashgrifoni/secrets-hygiene-kit/releases)
and the [CI runs](https://github.com/lucashgrifoni/secrets-hygiene-kit/actions/workflows/ci.yml)
for the current published state and execution evidence.

Product validation uses the maintainer's internal pilot with synthetic reports
and owned local consumers. No external participants or production adoption are
claimed. Promotion to a stable contract does not establish complete detector
coverage, absence of secrets or credential remediation.

Known limits: selected metadata may contain sensitive information supplied by
a caller; scanner completion must be enforced by its own step; waiver
approvers are recorded rather than authenticated; combined findings require
matching type, path and line; filesystem guards do not prevent concurrent
destination changes. Betterleaks 2.x support was tested with reports captured
from the 2.0.3 executable on Windows only.
DefectDojo reimport requires stable-ID matching; the tested consumer preserves
existing severities, so changed severity needs review. See [integration details](docs/integrations.md).
