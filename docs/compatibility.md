# Compatibility and support

This document defines the public contract for secguard 1.x. Version 1.0.0
promoted the 0.5.0 report-processing behavior to a stable contract, and the 1.1
versions follow it. None of them adds scanner execution, credential-provider access or
automatic remediation.

## Stable and experimental surfaces

| Surface | 1.x commitment | Reference |
| --- | --- | --- |
| CLI | Existing command names, documented options, defaults and exit meanings remain compatible within 1.x | [Quickstart](quickstart.md) and each command's `--help` |
| Canonical input and output | The `secguard.findings/v1` shape and reclassification rules remain compatible | [Documents and schema evolution](#documents-and-schema-evolution) |
| Waivers and catalog | Versioned policy documents, scope matching, expiry and explicit catalog selection remain compatible | [Policy and waiver decisions](#policy-and-waiver-decisions) |
| SARIF | SARIF 2.1.0, resolved severity, finding fingerprints and waived-result suppressions remain supported | [Identity and correlation](#identity-and-correlation) |
| Remediation exchange | `secguard.remediation/v1` remains a stable, active-only file exchange | [Remediation Hub](remediation-hub.md) |
| OPA and DefectDojo exports | The documented file formats and decision semantics remain supported for the tested consumers | [OPA and DefectDojo](integrations.md) |
| Composite Action | Documented inputs, defaults and output meanings remain compatible | [PR comments](pr-comments.md) and `action.yml` in the selected revision |
| Hub Python bridge | Experimental; tied to the reviewed Hub source, outside the 1.x compatibility guarantee | [Experimental Hub bridge](#experimental-hub-bridge) |

Python module paths, classes, private helpers and validator error wording are
implementation details, not a supported library API. Console tables, help
layout, Markdown prose and playbook text may change. Use JSON, SARIF, Action
outputs and process exit codes for automation rather than parsing display text.

## Version and deprecation policy

- Patch releases preserve the stable interfaces and correct defects. Security
  fixes can reject previously accepted malformed or unsafe input; the changelog
  must identify the rejection and its effect on callers.
- Minor releases can add opt-in commands, options, adapters and exports without
  changing existing invocations or existing versioned document shapes.
- Removing or renaming a stable interface, changing an existing default or exit
  meaning, or changing an identity algorithm requires a major release and
  migration notes. A deprecated interface remains available throughout 1.x;
  removal is announced in a minor release before a later major release.
- Catalog mappings, default classification data and response guidance can be
  reviewed and updated in a minor release. A documented security correction may
  also update them in a patch. These updates can change resolved severity and
  gate results without changing the document schema. The changelog must name
  changes that affect classification, waiver applicability or consumer identity.

Pin the secguard release or reviewed commit, detector versions and policy files
when reproducing a decision. Review classification changes before upgrading.
This policy does not promise identical findings across different detector
reports, catalogs, waiver files, check dates or software versions.

## CLI and CI decisions

The stable command families are `init`, `scan check`, `scan normalize`,
`scan verify-outputs`, `report`, `waivers check|list|add`,
`playbooks list|show|check`, `incident start`, `policy show` and `version`.
`scan verify-outputs` was added in 1.1.0. Run a command with `--help` for its
complete option list.

| Result | Exit | Meaning |
| --- | --- | --- |
| Successful operation | `0` | The requested operation succeeded; a gating command passed |
| Policy block | `1` | `scan check`, `waivers check` or `playbooks check` found its blocking condition |
| Processing or usage error | `2` | Input, arguments, policy, destination or processing prevented a valid result |

`scan check` defaults to `--format auto` and `--fail-on high`. Repeated `--input`
combines reports. An explicit format applies to every input. `--fail-on none`
disables the finding threshold but still blocks on expired waivers.

`scan normalize` classifies and combines findings without applying waivers or
evaluating a gate. `report` applies waivers for display but returns `0` after
successful rendering, including when it displays expired waivers. Use `scan
check` or `waivers check` to enforce policy. A generated file alone does not
establish a passing decision: a blocked check can write valid review artifacts.

The Action returns `verdict` as `PASS`, `BLOCK`, `ERROR` or `NO-REPORTS`, plus
`reports-found`, `comment-status` and `comment-id`. Missing individual report
paths are skipped; no present reports fails unless `allow-missing-reports` is
explicitly enabled. A present report does not prove that its scanner completed.
Playbook freshness checking is enabled by default and can fail the Action
independently of the finding threshold. PR publication is opt-in and preserves
a blocking gate; see [PR comments](pr-comments.md) for the trusted-repository
and bot-identity requirements.

The `--allow-override` option on waiver and playbook checks is for the generated
local pre-commit hooks. It requires `SECGUARD_OVERRIDE=1` and a sufficiently long
`SECGUARD_OVERRIDE_REASON`. `scan check` does not accept this bypass; do not pass
the hook option in CI.

## Documents and schema evolution

| Document | Direction and contents |
| --- | --- |
| `secguard.findings/v1` | Canonical input/output: `schema` and `findings`. Each finding includes classification, location, scanner/rule, ID, fingerprint and detector-reported verification. Optional metadata includes source coordinates, commit, remediation hint and corroborating scanners/rules. |
| `secguard.synthetic-findings/v1` | Synthetic input for fixtures and examples; it is not evidence that a scanner ran. |
| `secguard.waiver/v1` | YAML policy: `schema`, `waivers` and each waiver's ID, rule, path, reason, owner, approver and expiry. |
| `secguard.rules/v1` | YAML catalog: `schema`, fallback type, secret types and detector rule mappings. Local overrides are merged only when selected explicitly. |
| `secguard.policy-input/v1` | OPA snapshot: producer, check date, gate, expired waiver IDs and every finding with reconciled status and matching waiver IDs. |
| `secguard.remediation/v1` | Active-only exchange: producer, repository, check date, gate, omitted waived count and bounded occurrence records. |
| `secguard.outputs/v1` | Optional completion marker, added in 1.1.0: `complete`, the gate and the absolute local path, size and SHA-256 digest of each export. See [output safety](output-safety.md). |
| DefectDojo Generic Findings Import | `type: secguard`, producer version, description and active findings. This uses the consumer's format, not a secguard schema identifier. |
| SARIF 2.1.0 | Review output retaining active and waived findings; waived results carry external suppressions. |

Canonical JSON from `scan check --json` contains both active and waived findings;
it does not contain the gate decision or waiver status. Reimport reapplies the
selected catalog and waiver policy, recomputes derived classification and IDs,
and retains the stronger of imported and catalog severity. It does not replay
an authenticated historical decision. Use the OPA snapshot for reconciled
statuses or the remediation exchange for an active-only handoff with its gate.

The canonical, waiver, catalog and remediation models reject unknown fields. From
1.1.1 on, waiver and catalog files also reject what a review can miss: a key given
twice, a merge of a list (`<<: [*a, *b]`), a line break that Git does not show, any YAML
tag, an anchor without a value, and a quoted text over several lines when these are not
indented more than its entry or when it is between brackets. A catalog then also rejects
a key with a character that does not show or, in quotes, with a space at its start or end.
Canonical reimport and the remediation exchange also reject scalar type
coercions at their input boundaries. Waiver dates accept YAML dates or
`YYYY-MM-DD` strings. A version label is not permission to add arbitrary fields.

Existing `/v1` documents keep their field names, types, required/optional status
and meaning throughout 1.x. Adding a field, including an optional output field,
requires a new document schema identifier because older strict readers may
reject it. A new schema must be opt-in while `/v1` remains supported in 1.x;
the release notes must describe the producer/reader transition. Unknown schema
versions are rejected rather than silently interpreted as `/v1`. JSON whitespace
and object-key order are not part of the contract.

## Identity and correlation

Canonical findings merge by resolved secret type, repository-relative path and
line. The result retains the strongest severity and every contributing rule.
Primary selection ranks native fingerprints, presence of column and commit,
then scanner and fingerprint. The selected scanner/fingerprint and canonical ID
within a merge group do not depend on input order. Complete ranking ties can
retain the first observation's other metadata, so reversing tied reports can
change fields such as column, message or commit. Final sorting uses descending
severity, path, line and canonical ID; complete sorting ties can retain input
group order.

These identifiers have different purposes:

| Identifier | Identity basis and limits |
| --- | --- |
| Canonical `id` | Scanner and selected primary fingerprint; a richer observation or a different native fingerprint can change the selected primary and ID. It is not a credential identifier. |
| Canonical `fingerprint` | Selected detector fingerprint or a fallback derived from scanner, rule, path, line, column and message. Changes to those inputs can change identity. |
| SARIF `partialFingerprints["secguard/v1"]` | The canonical fingerprint. The rule ID is the canonical type at its catalog default severity, otherwise `<type>/<severity>`. |
| Remediation occurrence fingerprint | SHA-256 of repository, secret type, path, line and selected canonical fingerprint. Distinct locations remain distinct occurrences. |
| DefectDojo `unique_id_from_tool` | SHA-256 identity from secret type, path and line, prefixed with `secguard:`. Additional detector corroboration preserves it when these inputs remain unchanged. |

Preserving an identifier does not establish remediation. Moving source lines or
paths can create a new consumer record. Catalog changes that remap a secret
type can also affect correlation. Configure DefectDojo's stable-ID matching and
keep `close_old_findings=false`; its tested reimport behavior does not update
an existing finding's severity automatically. Review changed severities as
described in the [integration guide](integrations.md).

## Policy and waiver decisions

The severity order is `info`, `low`, `medium`, `high`, `critical`. A detector's
positive credential-verification claim raises severity to Critical. `true`,
`false` and `null` remain imported report values; secguard does not contact the
issuer to verify them. Unmapped rules use the catalog fallback and carry
`mapping: fallback`.

A local `.secguard/rules.yaml` is never discovered automatically. `--rules`
selects an override explicitly, and severity reductions produce a notice. An entry
replaces the packaged rule of the same name, and a detector block adds to the packaged
one. From 1.1.1 on, both also count in another spelling of the name. Letter case
makes no difference, nor does the choice of space or punctuation between two words, but
`slack-webhook` is not `SlackWebhook`. If a file has several spellings of a name, the
exact one counts first. In 1.1.0, an entry in another spelling has no effect on a packaged
rule, and names that differ only in letters outside `a-z` are the same name.

secguard cannot tell a misspelled name from the name of a rule of your own. The entry has
no effect on the rule that it seems to name, and nothing says so. A letter of another
alphabet that looks the same, such as U+0430 for `a`, does this too, and a review can miss
it. When the file changes, check the severities that `scan check` prints for a report with
those findings.

When `--waivers` is omitted, an absent `.secguard/waivers.yaml` means no waivers
and produces a notice. An explicitly selected file must exist, including the
default path when passed as an argument. Waiver-management commands require
their selected file to exist, except `waivers add`, which can create it.

Waiver matching is repository-relative: `*` stays within one path segment;
`**` can cross directories. From 1.1.1 on, a path that ends in `/.` is refused;
1.1.0 drops the dot, so `**/.` covers every file. Detector-scoped waivers must collectively cover
every contributing rule. Partial coverage leaves the finding active. A
`secret-type:` scope covers the canonical type across detectors.

An expiry date remains valid on that date and expires the following day. Any
expired waiver blocks `scan check`, even without a matching finding; expired
waivers suppress nothing. `waivers add` caps new expiries at 365 days and warns
above 90 days. Those creation limits do not make older files unreadable.
Owner and approver fields record a decision without authenticating identities;
repository review and access controls must protect policy changes.

## Supported environments and tested integrations

The supported runtime matrix is Python 3.12, 3.13, 3.14 and 3.15 on Linux, Windows
and macOS. Python 3.15 was added in 1.1.0. The package's Python floor is 3.12; a
permissive package constraint does not establish support for future Python
versions. Distribution is by versioned GitHub Release wheel and source archive.
PyPI is outside the supported distribution channels.

| Producer or consumer | Tested version and scope |
| --- | --- |
| Gitleaks | 8.30.1, JSON array from `dir` |
| TruffleHog | 3.101.0, JSON Lines from `filesystem` |
| detect-secrets | 1.5.0, scan baseline JSON |
| Betterleaks | 1.9.0, 1.x JSON array selected explicitly with `--format betterleaks`; from secguard 1.1.0 on, also 2.0.3, JSON and JSON Lines of file and Git scans |
| OPA | 1.21.1 with the packaged Rego v1 example and reconciled input |
| DefectDojo | 3.4.0 Generic Findings Import, with the documented matching and reimport settings |

These are bounded compatibility observations, not a claim that every release,
plugin, source mode or platform-produced report is supported. See the
[detector corpus](detector-compatibility.md) for capture provenance and limits.
Consumer evidence uses owned local environments and synthetic data; it does
not establish external adoption or production acceptance. GitHub Enterprise
Server PR publication needs its own deployment acceptance run.

Security maintenance and private reporting are defined in
[SECURITY.md](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/main/SECURITY.md).

## Experimental Hub bridge

The stable remediation file exchange is separate from the optional Python
bridge. The bridge targets Hub 0.1.0 at the source revision documented in the
[Hub guide](remediation-hub.md). Hub is a separate PreAlpha project; its reviewed
local source is not evidence of a compatible published package.

The bridge and its preview receipt remain experimental and may change in
a minor secguard release with migration notes. Preview mode does not open a
database. Applying an import requires an explicit isolated SQLite file and
`--apply`; imports and preview files do not share an atomic transaction.
Concurrent importers and production deployment require separate validation.
The bridge does not post tracker issues or close remediation tasks.

Version 1.1.0 pins the clean consumer source, adds an import lock and replaces the
experimental preview receipt with `secguard.hub-preview/v2`. See the Hub guide for
source verification, installation and recovery. This does not promote Hub to
stable support or change `secguard.remediation/v1`.

## Added in 1.1.0

Version 1.1.0 adds opt-in completion markers and metadata minimization. Existing
invocations, defaults, identity algorithms and stable schemas are unchanged, except
for the results listed under [migration](#migrating-from-100-to-110).
`scan verify-outputs` reports artifact completeness, including sets from a blocked
check; it does not turn that check into a pass. See [output safety](output-safety.md)
and the [metadata policy](metadata-policy.md).

It also reads Betterleaks 2.x reports, which 1.0.0 rejects with `2`. Findings use
the identity that `--format betterleaks` gives 1.x reports, except where 1.x kept a
`./` typed before a single file. The 1.x adapter and its detection are unchanged.
This support was tested with reports captured from 2.0.3 on Windows; see
[detector compatibility](detector-compatibility.md#betterleaks-2x).

## Migrating from 1.1.0 to 1.1.1

No file needs conversion. CLI arguments, defaults, schema identifiers, exit meanings
and finding identities are retained. Install the 1.1.1 wheel and change the reference
in the Action step or in the generated CI file. `secguard init` does not change a CI
file that is already there: in its install line, also change `python -m pip` to
`python -P -m pip`, or a `pip.py` in the checkout still runs in place of pip. From
1.0.0, read the next section too. These results can change; the
[changelog](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/main/CHANGELOG.md)
has the details:

- Some waiver and `--rules` files exit with `2`, because a review can misread them. Try
  yours with `secguard waivers check` and `secguard scan check --rules` before the
  change reaches CI.
- An entry of a `--rules` file that names a packaged rule or detector in another
  spelling now counts. It can raise or lower a severity; a notice names the lower ones.
- The Action installs the recorded versions of its packages in place of the newest ones.

For rollback, reinstall the 1.1.0 wheel and restore the previous reference. 1.1.0 reads
the waiver files that 1.1.1 writes.

## Migrating from 1.0.0 to 1.1.0

To go straight to 1.1.1, use 1.1.1 in place of 1.1.0 in these steps and apply the
section above too.

No file needs conversion. CLI arguments, waiver and catalog files, schema
identifiers, exit meanings and finding identities are retained. Version strings,
versioned playbook links and generated CI references change to 1.1.0. These results
are exceptions to the [policy for minor releases](#version-and-deprecation-policy):

- A Betterleaks 2.x report, which 1.0.0 rejects with `2`, is read, so its findings
  can block.
- JSON Lines records end only at a line feed. A report with U+0085, U+2028 or U+2029
  in free text, such as a commit author, or with a lone carriage return between JSON
  tokens, which 1.0.0 rejects, is read. A file with two or more records separated by
  another character, such as a lone carriage return, which 1.0.0 reads, exits with
  `2`. CRLF files are still read.
- An export is replaced instead of rewritten when that changes nobody's access. Other
  hard links to it keep the previous content and, on macOS, an access control list
  set on the export itself is lost. On Windows, the file takes the letter case of the
  name you give. An export that has other hard links and must be written in place is
  refused with `2`. See [output safety](output-safety.md).
- On Windows, an existing export marked hidden or system, which 1.0.0 refuses with
  `2`, is written.
- `incident start --output` refuses a destination that is not a regular file, such as
  `/dev/null`, as the other commands already did.
- The error for an empty report says that the file is empty. Its exit code is the
  same.
- The experimental Hub bridge accepts only the source commit named in the
  [Hub guide](remediation-hub.md), and its receipt is `secguard.hub-preview/v2`.

To migrate:

1. Preserve the 1.0.0 wheel, detector versions, policies and representative
   sanitized reports so the previous environment can be reproduced.
2. Install the versioned 1.1.0 wheel in a separate virtual environment using the
   [README instructions](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/v1.1.0/README.md#install-110).
   Update a composite Action reference to the reviewed 1.1.0 release commit. A CI file
   that `secguard init` generated with 1.0.0 still installs 1.0.0: change `@v1.0.0` to
   `@v1.1.0` in its install line. In the GitHub workflow, also remove `cache: "pip"` if
   the repository has no `requirements.txt` or `pyproject.toml`, because
   `actions/setup-python` stops the job there.
3. Replay passing, blocking, malformed-input and expired-waiver cases with the
   same reports, catalog, waivers and explicit `--today` date. Compare exit
   status, classification, IDs, waiver applicability and exported decisions.
4. Move a Betterleaks scanner to 2.x as a separate step. Auto-detection, the only
   mode of the composite Action, reads 1.x findings as `gitleaks:` and 2.x findings
   as `betterleaks:`. Their IDs change and `gitleaks:` waivers no longer match them;
   waivers for a `secret-type:` keep matching. See
   [detector compatibility](detector-compatibility.md#betterleaks-2x).

For rollback, first remove `--output-manifest`, `--minimize-metadata` and
`scan verify-outputs` from scripts, because 1.0.0 does not have them. Then reinstall
the 1.0.0 wheel and restore the previous reference in the Action step or the generated
CI file. 1.0.0 reads the canonical JSON that 1.1.0 writes, but not Betterleaks 2.x
reports.

## Migrating from 0.5.0 to 1.0.0

No functional migration is planned for this transition. Existing CLI arguments,
waiver/catalog files, schema identifiers, exit meanings and export identity
algorithms are retained. Version strings and versioned playbook links change
to 1.0.0. The compatibility policy above becomes the maintenance commitment;
the experimental Hub bridge is excluded from that commitment.

1. Preserve the 0.5.0 wheel, detector versions, policies and representative
   sanitized reports so the previous environment can be reproduced.
2. Install the versioned 1.0.0 wheel in a separate virtual environment using the
   [README instructions](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/v1.0.0/README.md#install-100).
   Update a composite Action reference to the reviewed 1.0.0 release commit.
3. Replay passing, blocking, malformed-input and expired-waiver cases with the
   same reports, catalog, waivers and explicit `--today` date. Compare exit
   status, classification, IDs, waiver applicability and exported decisions.
   Account for the expected producer version and playbook-link changes.
4. For optional consumers, validate their documented settings before reimport.
   Preserve DefectDojo triage and review stored severity; use a dedicated Hub
   database and review an interrupted import before retrying.

For rollback, restore the prior virtual environment or install the preserved
0.5.0 wheel in a clean one, then restore the reviewed Action reference and
policy snapshot. The core has no database migration. Consumer changes and Hub
imports need their own recovery procedure; downgrading secguard does not undo
them. An expired waiver remains expired after rollback.

The operational limits remain: 64 MiB per report, in-memory aggregation without
an aggregate memory cap, 16 MiB/10,000 findings per remediation exchange,
selected metadata that may contain caller-supplied sensitive text, and output
preflight without filesystem isolation or an atomic multi-file transaction.
Successful processing is not proof of complete scanner coverage, credential
revocation or a repository free of secrets.
