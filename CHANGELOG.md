# Changelog

## [1.1.0] - 2026-12-29

- Read Betterleaks 2.x JSON and JSON Lines reports with `--format betterleaks`
  or auto-detection. A report needs a completed scan record that counts the
  findings present; interrupted, truncated or concatenated reports exit with `2`.
  So do scans of standard input, containers, code hosts, buckets and single URLs,
  and reports whose rule, path or commit was masked by `--redact`. A real file name
  with `REDACTED` or three dots is refused too, except route names. With a
  percentage, such as `--redact=95`, a name in brackets can become a route name
  and is read.
  Auto-detection still reads an empty file as TruffleHog output without findings;
  `--format betterleaks` refuses it. A finding gets the same ID and fingerprint as
  in a 1.x report read with `--format betterleaks`, unless 1.x kept a `./` typed
  before a single file. The secret digest in 2.x reports is never read. Tested with
  reports captured from the official 2.0.3 executable on Windows. Betterleaks 1.x
  input is unchanged.
- Accept JSON Lines records with U+0085, U+2028 or U+2029 in free text, such as a
  commit author in a TruffleHog report, or with a lone carriage return between JSON
  tokens. These valid reports were rejected with exit `2`. Only a line feed now
  separates records: a file with two or more records separated by another character,
  which 1.0.0 read, exits with `2`. CRLF files are still read.
- Stop reporting an empty file as zero findings when `--format` names a format
  that refuses it, such as `gitleaks`, `betterleaks` or `detect-secrets`. The error,
  still with exit `2`, now says that the file is empty. With the default `auto`, an
  empty file is still accepted as TruffleHog output, with a notice.
- Add Python 3.15 to the supported versions on Linux, Windows and macOS.
- Repeat the producer capture with TruffleHog 3.101.0. Its redacted reports are
  identical to those of 3.97.9.
- Stage report exports before publication and replace individual files through
  same-directory temporary files. As before, an export keeps its owner, group and
  permissions, and a new one follows the umask or the access control list of its
  directory. An export that cannot be replaced without changing who can open it is
  written in place. Add opt-in `--output-manifest` and `scan verify-outputs` for
  checksummed completion evidence. Multi-file rollback and filesystem isolation are
  not provided.
- Add opt-in `--minimize-metadata` to check, normalize and report: remove caller
  prose after deriving identities, retain stable schemas and gate semantics,
  and minimize processing diagnostics. Identity/location fields still require
  review before sharing.
- Pin the experimental Hub bridge to the reviewed clean 0.1.0 source; reject
  overlapping imports, invalidate stale previews and distinguish partial
  imports from committed-database/output failures. The experimental receipt
  changes to `secguard.hub-preview/v2`; downstream receipt consumers need an
  explicit schema update. The stable remediation exchange is unchanged.
- Move security maintenance to the latest 1.1.x release and main; 1.0.0 is
  superseded when 1.1.0 is published.
- Update generated CI starter references and installation examples to 1.1.0. The
  GitHub starter no longer asks `actions/setup-python` for its pip cache. Asking for it
  stops the job in a repository without `requirements.txt` or `pyproject.toml`. The
  starter and the composite Action use `actions/setup-python` 7.1.0, and the starter
  `actions/upload-artifact` 7.0.2.

### Migrating to 1.1.0

Reports, waivers, catalogs and versioned documents need no conversion, and finding
identities are retained. Initialized projects keep their files and pins, so a CI file
that 1.0.0 generated still installs 1.0.0.

These results can differ from 1.0.0:

- Betterleaks 2.x reports and the JSON Lines reports described above, which exited
  with `2`, are read, so their findings can block.
- A JSON Lines file with two or more records separated by something other than a line
  feed, such as a lone carriage return, exits with `2`. CRLF files are still read.
- Exports are usually replaced instead of rewritten. Other hard links to one keep the
  previous content and, on macOS, an access control list set on the export itself is
  lost. On Windows, the file takes the letter case of the name you give. An export with
  other hard links that must be written in place exits with `2`.
- On Windows, an existing export marked hidden or system, which exited with `2`, is
  written.
- `incident start --output` refuses a destination that is not a regular file.

Move a Betterleaks scanner to 2.x as a separate step. Auto-detection, the only mode of
the composite Action, reads 1.x findings as `gitleaks:` and 2.x findings as
`betterleaks:`. Their IDs change and `gitleaks:` waivers no longer match them. Waivers
for a `secret-type:` keep matching.

The packaged playbooks were reviewed on 2026-10-05. The freshness check, which the
Action, the CI starters and the pre-commit starter run by default, fails for this
version from 2027-04-04 on.

Consumers of the experimental Hub receipt must select `secguard.hub-preview/v2`.
See [compatibility and support](docs/compatibility.md#migrating-from-100-to-110)
for the procedure and the rollback.

## [1.0.0] - 2026-10-15

- Define the stable 1.x contract for the existing CLI, exit codes, document
  schemas, waiver policy, finding identity and composite Action.
- Document compatibility, deprecation and schema evolution, supported Python
  environments, tested producer/consumer versions and rollback to 0.5.0.
- Keep the optional Remediation Hub Python bridge experimental; retain the
  stable `secguard.remediation/v1` file exchange.
- Set the 1.0 security maintenance policy to the latest 1.0.x release and main;
  earlier beta releases are superseded when 1.0.0 is published.
- Update generated CI starter references and installation examples to 1.0.0.

### Migrating to 1.0.0

The CLI's runtime behavior, schema identifiers, waiver/catalog file formats,
gate exits and export identity algorithms are retained from 0.5.0. Producer
version strings, versioned playbook links and generated CI references change
to 1.0.0. Existing scanner reports and policies do not require conversion.

Pin the reviewed release, preserve scanner versions and policy snapshots, and
replay representative decisions with an explicit check date before switching
CI. See [compatibility and support](docs/compatibility.md) for the stable
interfaces, consumer settings and migration/rollback procedure. Internal pilot
results and historical corpus captures do not establish external adoption or
production acceptance.

## [0.5.0] - 2026-10-07

- Accept repeated `--input` in `scan normalize`, sharing classification and
  coalescing with `check` and `report` without evaluating waivers.
- Reject output collisions with inputs, selected policies and other exports
  before the first write, including aliases and existing hardlinks. Reject
  linked destinations and invalid file/directory layouts in the same preflight.
- Label console and Markdown verification as imported from the detector report.
  Preserve JSON verification values, SARIF, severity escalation and gate exits.
- Accept canonical `secguard.findings/v1` input with strict schema validation,
  recomputed classification/IDs and a conservative severity floor.
- Add an explicit Betterleaks 1.x JSON adapter and a corpus captured with 1.9.0.
- Export reconciled OPA input and package a Rego v1 policy; validate actual OPA
  allow, deny, expired-waiver, invalid-input and undefined-query behavior.
- Export active findings for DefectDojo Generic Findings Import, with stable
  identifiers and `verified=false`. Document matching and severity-review settings.
- Extend CLI/distribution CI to macOS and run composite Action cases on Windows.

### Migrating to 0.5.0

An explicit `--waivers FILE` now requires an existing file, even with
`--fail-on none`. Omit the flag to use an optional `.secguard/waivers.yaml` default.
The composite Action's empty `waivers` input uses that default; nonempty paths
are required. Pipelines that previously selected an absent policy must either
provide the reviewed file or deliberately use the optional default.

Choose distinct destinations for every export; in-place transformation of inputs
or policies is refused with exit `2`. Console labels change from `verified=live`
to `verified=detector:true`, `verified=detector:false` or `verified=not-reported`.
Use JSON for machine parsing. The preflight is not an atomic transaction and
does not prevent concurrent filesystem changes or later I/O failures.
The 0.4.0 release artifacts remain unchanged. New integrations exchange files;
the core does not run OPA, scanners or a DefectDojo server.

## [0.4.0] - 2026-10-05

### PR summaries

- Add opt-in counts-only comment publication to the composite action.
- Validate repository, PR head and bot identity before updating a marker comment.
- Bound inputs, HTTP responses and pagination; reject redirects and stale evidence.
- Preserve the gate's blocking result when publishing and confirm identical replay
  without adding another comment.

### Remediation handoff

- Add `--remediation` with an explicit `--repository` to export active findings.
- Preserve resolved severity, location and occurrence identity; omit waived
  findings, detector digests and free-text metadata.
- Package an opt-in bridge to the AppSec Remediation Hub 0.1.0 Python models,
  with local database selection, replay checks and GitHub issue payload previews.
- Bound the handoff to 16 MiB and 10,000 findings before writing scan outputs.
- Reject unrelated databases and collisions with SQLite journal, WAL and SHM files.

### Compatibility and validation

- Add sanitized positive and clean reports generated by Gitleaks 8.30.1,
  TruffleHog 3.97.9 and detect-secrets 1.5.0, with provenance and regeneration.
- Permit pytest 9 while retaining the pytest 8.2 minimum.
- Extend installed-distribution checks to the remediation exchange and test the
  publisher's PASS, BLOCK and replay behavior in an authorized repository PR.

### Migrating to 0.4.0

PR publication remains disabled by default. Explicitly enable it only in a
trusted same-repository PR job with permission to write issue comments.
The remediation exchange is a separate, active-only contract; existing JSON and
SARIF outputs retain their waiver visibility. The Hub bridge never posts issues
or changes provider credentials.

## [0.3.0] - 2026-10-05

### Gate and input handling

- Reject malformed detect-secrets documents instead of accepting missing results.
- Distinguish clean empty TruffleHog output from formats requiring JSON.
- Reject unsafe identifiers and prevent validation errors from echoing unknown keys.
- Return processing-error status for unreadable policies, write failures and oversized JSON numbers.
- Limit each report to 64 MiB with a bounded read before parsing.
- Preserve each detector's evidence through repeated finding merges.
- Show severity reductions from explicit catalog overrides, including fallback changes.
- Replace backtracking waiver matching with predictable directory-aware matching.
- Show partial waiver scopes even when they cover a different finding completely.

### Output and response

- Guard output and scaffold destinations against symlinks, Windows junctions,
  parent-component redirects and literal-tilde path confusion.
- Escape waiver IDs and other metadata in Markdown output.
- Ignore structured scanner descriptions and preserve distinct long fingerprints.
- Encode SARIF paths as URIs and export resolved severity.
- Review all 13 playbooks against provider documentation on 2026-10-05.
- Clarify issuer containment, consumer adoption, derived access and audit limits.

### Distribution

- Publish versioned wheel and source assets through GitHub Releases.
- Test Python 3.12, 3.13 and 3.14 on Linux and Windows.
- Exercise the composite Action in GitHub and install both distributions outside
  the checkout.
- Pin workflow dependencies and preserve scanner operational failures in starters.
- Include dependency review, a CycloneDX inventory, checksums and build provenance.
- Restore the canonical Apache-2.0 license and SPDX package metadata.

### Migration notes

SARIF default severities retain the canonical type ID. Overrides now always use
`<type>/<severity>`, such as `aws-access-key/critical`, and security severity
reflects the resolved finding. Existing imported alerts may transition once
when this rule identity changes.

Native Gitleaks fingerprints longer than 160 characters are hashed in full.
Their identity changes from the previously truncated representation; normal
short fingerprints retain their identity.

A catalog override is used only with explicit `--rules`. Empty Gitleaks,
detect-secrets and synthetic files are input errors. Empty TruffleHog reports
remain valid, with a notice; enforce scanner success in the preceding step.

## [0.2.0] - 2026-08-05

Added Gitleaks, TruffleHog and detect-secrets ingestion, a canonical catalog,
combined findings, SARIF and Markdown reports, 13 response playbooks, the
composite Action and CI starters.

## [0.1.0] - 2026-05-18

Initial local CLI, waiver model, scaffold templates and response guidance.
