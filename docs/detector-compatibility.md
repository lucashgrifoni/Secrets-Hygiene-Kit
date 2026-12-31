# Detector compatibility corpus

## Betterleaks 1.9.0

The [Betterleaks corpus](https://github.com/lucashgrifoni/secrets-hygiene-kit/tree/main/tests/fixtures/betterleaks-1.9.0) was captured on
Windows amd64 with the official 1.9.0 executable and checksum-verified archive.
The actual `dir` scan returned two findings for constructed input and none for
clean input. The malformed path case is derived test data, not producer output.
The [provenance record](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/main/tests/fixtures/betterleaks-1.9.0/provenance.json) records
binary, input, raw-report and sanitized-fixture hashes and command arguments.
Credential validation was not enabled for the capture.

Select the adapter explicitly:

```console
secguard scan normalize --input betterleaks.json --format betterleaks --output betterleaks-canonical.json
secguard scan check --input betterleaks-canonical.json --input trufflehog.jsonl
```

Betterleaks 1.x uses an array resembling Gitleaks JSON. Auto-detection keeps
Gitleaks identity for that ambiguous shape; the explicit adapter keeps
`betterleaks:` rule identity and independent waiver scopes. Reported
`ValidationStatus: valid` maps to true/Critical; invalid and revoked map to false.
Missing, unknown, error and needs-validation map to null. Unrecognized values
fail rather than silently weakening results. These are imported report claims,
with no provider request by secguard.

The capture script requires the pinned Windows binary hash; its help describes
reproduction:

```console
python scripts/capture_betterleaks_fixtures.py --help
```

Regression tests check corpus hashes, identity, classification, clean/malformed
inputs, verification semantics and credential-canary redaction.

## Betterleaks 2.x

Reading 2.x reports requires secguard 1.1.0 or later; 1.0.0 accepts the 1.x array
only.
The adapter follows the JSON Schema, writer source and migration notes published
with [Betterleaks 2.0.3](https://github.com/betterleaks/betterleaks/tree/v2.0.3/docs).
Its [corpus](https://github.com/lucashgrifoni/secrets-hygiene-kit/tree/main/tests/fixtures/betterleaks-2.0.3)
holds seven reports captured on Windows amd64 with the official 2.0.3
executable: file, folder and Git scans with findings, a scan with a masked rule
and path, clean scans in both formats and a failed scan. Its provenance record
holds the same kinds of hashes and arguments as the 1.9.0 one. Validation was not
enabled, and executables for other systems were not tested.

```console
betterleaks git . --redact --silent --exit-code 0 --output betterleaks.json
secguard scan check --input betterleaks.json --input trufflehog.jsonl
```

`--exit-code 0` leaves the decision on findings to secguard; a scan that fails
still exits with a nonzero code. Betterleaks 2.x also prints each finding on
standard output, which CI keeps in the job log; `--silent` stops that and keeps the
scanner log. A scan does not contact credential providers unless `--validate`,
`--analyze` or their environment variables enable it.

`--redact` masks the secret of each finding. A different secret elsewhere in the
finding, such as in its commit message or file name, stays in the report. 2.x also
masks other captured values, such as the scheme, user or host of a URL that holds a
password, wherever they occur in the finding: `src/http_client.py` can arrive as
`src/REDACTED_client.py`. Findings of different files would then look like one,
and a mapped rule would lose its severity. A report with a masked rule, path or
commit therefore exits with `2`, and so does one without a commit if an attribute
name is masked, because it may be the commit's. Scan again without `--redact`, keep
that report outside the repository and delete it after the check. Without `--silent`,
this scan would print the secrets:

```console
betterleaks git . --silent --exit-code 0 --output ../betterleaks-private.json
secguard scan check --input ../betterleaks-private.json --input trufflehog.jsonl
```

secguard does not read the secret, but it writes file paths to its outputs. If a
file name holds a secret, the outputs hold it too, so review them before sharing.

Use `--redact` without a percentage. `--redact=95` can turn `[user].ts` into
`[...].ts`, which is also a real route name and is read.

A file whose real name contains `REDACTED` or three dots is refused in the same way,
even without `--redact`. The exceptions are route names such as `[...slug]`,
`[...].ts` and `(...)photo` at the start of a folder or file name. Names such as
`(.)[...slug]` and `blog-[...slug]`, a folder named only `[...]` and a route file at
the root of an archive are refused.

Renaming the file does not help a Git scan, because history keeps the old name. Deal
with its finding by hand, then skip the path in a Betterleaks configuration passed
with `--config`. Write the path as the report shows it; `betterleaks fs .` puts `./`
before it. Save the file as UTF-8 without a byte order mark:

```toml
prefilter = '''attributes["path"] == "docs/v1...v2.env"'''

[extend]
useDefault = true
```

Scan a repository with `betterleaks git .`. It reads only the commits in the
checkout, and `actions/checkout` fetches one unless you set `fetch-depth: 0`. By
default it skips changes made in a merge commit, such as a conflict resolution; add
`--include=merges` to cover them.
A finding that the merge also carries can then get another ID. Unlike 1.x,
`betterleaks fs .` also reads the `.git` folder, so it can report findings inside
Git storage.

JSON and JSON Lines are detected automatically. A report needs schema version
`"1"` and one final scan record, with state `complete` and a count equal to the
findings present. Anything else exits with `2`, except an empty file. Betterleaks
closes the report of an interrupted scan as valid JSON, so one without findings
would otherwise look clean. Reports from the Betterleaks Go SDK have no scan
record and are refused, except an empty list, which is also a clean 1.x report.
Use waivers instead of removing findings from a report.

Do not join other output to a JSON Lines report. After version 1.1.0, a record that is
neither a finding nor the scan exits with `2`, such as the result of
`betterleaks validate --jsonl` or an empty list of findings without the scan. 1.1.0
ignores such a record before the scan record. With automatic detection it refuses a
report that starts with the result of `validate`.
Fields that secguard does not know are ignored, because Betterleaks adds them without
changing the schema version.

`complete` does not mean that everything was read. Betterleaks skips files it
cannot open, damaged archives, and commits and files over its limits. The report
does not mention them; the scanner log usually does, so check it for skipped
content. `--git-max-blob-mib` raises the size limit for files in Git.

Only filesystem and Git scans are read; reports of other scans exit with `2`.
Findings of a container, code host, bucket or URL scan can share a path without
coming from the same place. On standard input, a patch that Betterleaks does not
recognize, such as a UTF-16 file written by `>` in Windows PowerShell 5.1, ends as
a complete scan without findings. To check a range of commits, add
`--revision <base>..<head>` to the first command of this section.

Auto-detection reads an empty file as TruffleHog output without findings and
accepts it with a notice. A Betterleaks `.jsonl` scan killed before its first
finding leaves an empty file; a `.json` report starts with a header, so it is
refused when cut short. Prefer `.json`, or select `--format betterleaks`, which
refuses an empty file. In both cases the scanner step must succeed.

The adapter reads rule, description, path, start line and column, `git.sha` and
`analysis.status`, whose values map as in 1.x. It never reads `match`, which holds
the secret and a SHA-256 of it that `--redact` keeps. As with the other producers,
a finding without a relative file path is an input error. That affects Git content
without a file, such as commit messages, notes and unreachable objects. Merge
commits have a path and are read.

2.x replaced the 1.x location fingerprint with that digest. secguard rebuilds
the 1.x form, `[commit:]path:rule:line`, so a finding with the same rule, path,
line and commit keeps its ID, SARIF fingerprint and waiver matches after a
scanner upgrade, provided the 1.x report was read with `--format betterleaks`.
Auto-detection reads 1.x reports as Gitleaks; in 2.x those findings get new IDs,
and `gitleaks:` waivers no longer match them. The `./` that `betterleaks fs .`
writes before each path is dropped, because 1.x did not write it. 1.x did keep a
`./` typed before a single file; findings from such a scan get a new ID and keep
their waivers. Every Betterleaks rule mapped by the packaged catalog exists in
the default rules of both 1.9.0 and 2.0.3.

The 2.x capture script also requires the pinned Windows binary hash:

```console
python scripts/capture_betterleaks_v2_fixtures.py --help
```

## Original producer corpus

secguard parses detector reports. The corpus in
[`tests/fixtures/producer_versions`](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/main/tests/fixtures/producer_versions) records
formats observed by running pinned producers against synthetic inputs on
2026-12-28. It provides regression evidence for the cases below.

| Producer | Version | Captured format | Positive findings | Clean findings |
| --- | --- | --- | ---: | ---: |
| [Gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) | 8.30.1 | JSON array, `dir` source | 3 | 0 |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog/releases/tag/v3.101.0) | 3.101.0 | JSON Lines, `filesystem` source | 2 | 0 |
| [detect-secrets](https://pypi.org/project/detect-secrets/1.5.0/) | 1.5.0 | Scan baseline JSON | 2 | 0 |

The capture environment was Windows 11, amd64, Python 3.12.10. Gitleaks used its
built-in rules. TruffleHog selected `AWS,Github`; detect-secrets used its default
plugins. The source directory contained only a generated `config.env`. The
positive input held constructed AWS and GitHub patterns; the clean input held
`APP_MODE=demo`. Both controls exited successfully in all three producers.

## Observed classification

| Producer rule | Source line | Canonical type | Default result |
| --- | ---: | --- | --- |
| `gitleaks:aws-access-token` | 2 | `aws-access-key` | high |
| `gitleaks:generic-api-key` | 3 | `generic-api-key` | low |
| `gitleaks:github-pat` | 4 | `github-pat` | high |
| `trufflehog:AWS` | 2 | `aws-access-key` | high, unverified |
| `trufflehog:Github` | 4 | `github-pat` | high, unverified |
| `detect-secrets:AWS Access Key` | 2 | `aws-access-key` | high, unverified |
| `detect-secrets:GitHub Token` | 4 | `github-pat` | high, unverified |

All captured locations were relative `config.env` paths. The AWS and GitHub
findings merge across the three producers while retaining their detector rules.
The Gitleaks generic finding remains a separate low-severity finding.

## Provenance and redaction

[`producer-lock.json`](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/main/tests/fixtures/producer_versions/producer-lock.json)
records the official download URLs, archive hashes, executable hashes and seven
wheel versions/hashes used for capture. Archive hashes matched both release
asset digests and the vendors' checksum files. Wheel hashes matched PyPI's
published digests. Signature verification was not performed.

[`provenance.json`](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/main/tests/fixtures/producer_versions/provenance.json) records
producer versions, commands, regeneration-script hash, input hashes, original report hashes, curated
fixture hashes and observed rule/location metadata. Original reports and
execution receipts remain in the ignored evidence area. The committed files
retain native field names, containers, types, coordinates and detector names.
The following transformations make them suitable for publication:

- Gitleaks credential, match, commit-message and author/email fields contain
  canaries wherever the producer supplied a nonempty value.
- TruffleHog raw, redacted, extra-data, secret-parts and structured-data fields
  contain canaries wherever the producer supplied a string value. Containers,
  empty strings, booleans and nulls retain their native shape.
- detect-secrets hashes become obvious 40-digit synthetic canaries. Its
  `generated_at` field is fixed at `2026-10-05T00:00:00Z`.
- Entries are sorted and serialized with UTF-8 and LF endings so fixture hashes
  survive checkout across operating systems.

Each `malformed` file is derived from its positive fixture by replacing the
first required rule name with an object containing a canary. These are negative
test inputs; the producers did not emit them.

## Reproduction

Download the versions above from their official sources and check them against
the lock. Install detect-secrets and the wheel versions listed in the lock in an
isolated environment. Keep binaries, environments and caches under the ignored
`tests/.local` directory. `scripts/regenerate_detector_fixtures.py` writes its
inputs, reports and receipts to the ignored
`tests/.local/producer_versions` directory.

The capture uses these producer arguments from the synthetic directory:

```text
gitleaks dir . --exit-code 0 --report-format json --report-path <REPORT> --no-banner --no-color --log-level error
trufflehog filesystem . --json --no-verification --no-update --fail-on-scan-errors --concurrency 1 --log-level=-1 --include-detectors=AWS,Github
detect-secrets scan --all-files --no-verify
```

The [`regeneration script`](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/main/scripts/regenerate_detector_fixtures.py) creates
the inputs, checks versions and pinned native executable hashes, captures the
reports and applies the transformations above. It accepts explicit CLI paths:

```text
python scripts/regenerate_detector_fixtures.py --gitleaks <GITLEAKS_CLI> --trufflehog <TRUFFLEHOG_CLI> --detect-secrets <DETECT_SECRETS_CLI>
```

The recorded Windows capture ran detect-secrets through a `.py` loader instead of
its installed command. The loader put the folder with the installed wheels on
`sys.path`, then called the unmodified `detect_secrets.main.main` entrypoint under
`python -S`. The manifest records its digest and kind; the package itself came from
the verified wheel. The loader changed no detector logic, and an ordinary
environment can use the detect-secrets executable.

The native binary lock covers the recorded Windows distributions. To capture a
different distribution, verify its official asset and update the executable
hashes in the lock before regeneration.

Verification-capable producers ran with `--no-verification` or `--no-verify`,
and TruffleHog ran with `--no-update`. Provider credentials were excluded from
the child environment. These controls do not constitute an operating-system
network sandbox or a measurement of all network activity. Flag semantics are
documented in the pinned [TruffleHog source](https://github.com/trufflesecurity/trufflehog/blob/v3.101.0/main.go)
and [detect-secrets documentation](https://github.com/Yelp/detect-secrets/blob/v1.5.0/README.md).

## Regression checks and limits

[`test_producer_versions.py`](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/main/tests/test_producer_versions.py) contains 26
cases covering the recorded corpus. The tests need no producer installation.

| Contract | Cases | Oracle |
| --- | ---: | --- |
| Version/report provenance | 1 | Versions, hashes, successful capture and fixture identity |
| Positive parsing/classification | 3 | Auto and explicit parsing agree with the observed rules, types and severities |
| Clean parsing | 3 | Auto and explicit parsing produce zero findings |
| Malformed parsing | 3 | Input error without echoing canaries |
| Positive/clean CLI outputs | 6 | Gate exits 1/0; counts agree; console, JSON, SARIF, Markdown, PR comment and remediation exchange omit canaries |
| Canonical JSON stdout | 3 | Finding counts and absence of canaries |
| Markdown stdout | 3 | Report rendering and absence of canaries |
| Malformed CLI outputs | 3 | Exit 2, no traceback, no partial outputs and no canaries |
| Cross-producer merge | 1 | Three findings, all correlated rules retained, input order independent |

```text
python -m pytest tests/test_producer_versions.py
```

The corpus covers the listed versions, source modes and synthetic patterns.
Other detector versions, plugins, source modes and platform-produced formats
remain outside this matrix. Credential verification is disabled, so these
fixtures provide no evidence about live credentials or provider access.
