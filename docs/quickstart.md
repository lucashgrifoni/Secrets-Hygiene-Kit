# Quickstart

Install the versioned wheel using the [README](https://github.com/lucashgrifoni/secrets-hygiene-kit/blob/main/README.md#install-111).
Use the virtual environment's executable for every command below.

These examples target 1.1.1. Earlier release artifacts retain their original behavior.
See [compatibility and support](compatibility.md) for the 1.x contract and
migration from 1.0.0 and 0.5.0.

## 1. Create the starter files

```console
secguard init . --ci github
```

This creates `.secguard/waivers.yaml`, a pre-commit configuration and a
GitHub workflow without overwriting existing files. Choose `--ci gitlab`,
`both` or `none` as needed. Use `--dry-run` to preview changes and
`--force` only when overwriting the selected files is intended.

## 2. Produce reports

Install and pin the detector version separately. Run its step successfully
before calling secguard. Examples:

```console
gitleaks git --no-banner --redact --exit-code 0 --report-format json --report-path gitleaks.json
trufflehog git file://. --json --fail-on-scan-errors > trufflehog.jsonl
detect-secrets scan > .secrets.baseline
```

Gitleaks uses secguard for the finding threshold while preserving operational
errors. TruffleHog's scan-error option preserves incomplete-scan failures.
An empty TruffleHog report is valid only when its preceding scanner run
succeeded. secguard cannot infer scanner success from an empty file.

In Windows PowerShell 5.1, `>` writes UTF-16, which secguard refuses. Use PowerShell 7
or pass the whole command to `cmd`:

```console
cmd /c "trufflehog git file://. --json --fail-on-scan-errors > trufflehog.jsonl"
```

These commands collect reports; secguard does not execute any detector.

## 3. Evaluate the gate

```console
secguard scan check --input gitleaks.json --input trufflehog.jsonl --input .secrets.baseline --fail-on high
```

Formats are inferred from content. `--format` selects an explicit format;
all inputs in that invocation must follow it. Exit codes are `0` for PASS,
`1` for BLOCK and `2` for processing errors.

Each report has a 64 MiB input limit. A larger report exits with code `2`;
collect a smaller repository scope rather than treating that error as a scan result.

At a shared type, path and line, findings combine at the highest reported
severity. `Verified: true` in a TruffleHog report raises severity to Critical;
the CLI's `verified=detector:true` label refers to that imported report claim.
`verified=detector:false` and `verified=not-reported` do not establish that a
credential is invalid. secguard does not contact the provider.

For canonical JSON without waiver evaluation, normalize the original reports:

```console
secguard scan normalize --input gitleaks.json --input trufflehog.jsonl --input .secrets.baseline --output findings.json
```

Repeat `--input` to combine detectors with the same classification and
coalescing as the gate. Normalization exits with `0` when it succeeds, even
with Critical findings. Use `check` to enforce a severity threshold.
Canonical `secguard.findings/v1` JSON is also accepted as input. For example:

```console
secguard scan check --input findings.json --sarif secguard.sarif
```

Reimport recomputes classification and identifiers and preserves the stronger
imported/catalog severity. It does not prove the report's source is trustworthy.
Use `--format betterleaks` for Betterleaks 1.x JSON; auto-detection treats its
ambiguous array as Gitleaks. Normalize it explicitly before combining producers.
[Betterleaks 2.x](detector-compatibility.md#betterleaks-2x) reports are detected
automatically.

## 4. Export evidence

```console
secguard scan check --input gitleaks.json --json findings.json --sarif secguard.sarif --markdown report.md --pr-comment comment.md
```

These options write files. Upload SARIF through your workflow. For optional
automatic PR summaries, configure the composite action as described in
[PR comments](pr-comments.md).

Give each export a distinct path, separate from every input, the selected
waiver file and any explicitly selected rule catalog. A conflicting destination
exits with `2`, in nearly all cases before any export is written. secguard prepares
every export before it changes a file; sequential publication can still leave a mixed
set after a later I/O error. Use the optional completion marker and verification
command in [output safety](output-safety.md) when a consumer needs evidence that all
selected exports were completed.

secguard also offers opt-in `--minimize-metadata` on `scan check`,
`scan normalize` and `report`. Read the [field policy](metadata-policy.md) before
sharing exports; identity and location metadata still require review.

To hand off active findings, add `--remediation remediation.json --repository
acme/example`. The [Hub bridge](remediation-hub.md) validates the exchange and
offers a local import plus GitHub issue preview.
Add `--opa-input opa.json` or `--defectdojo defectdojo.json` for the external
consumers described in [OPA and DefectDojo](integrations.md).

An omitted waiver flag uses the optional `.secguard/waivers.yaml` default.
If `--waivers FILE` is explicit, FILE must exist or the command exits with `2`.

SARIF rules identify the canonical type, with a severity suffix for overrides.
Waived findings remain visible as suppressions. Review sensitive metadata
before sharing any output.

## 5. Respond or document an exception

For a real exposure:

```console
secguard incident start --secret-type aws-access-key --leaked-via public-github-issue
```

Use the [incident guide](incident-flow.md) to establish authority, containment
and evidence. Source cleanup alone does not invalidate a credential.

For a confirmed synthetic fixture, record a reviewed exception:

```console
secguard waivers add --rule "secret-type:aws-access-key" --path "tests/fixtures/**" --reason "Synthetic detector fixture." --owner appsec@example.invalid --approver security-lead --expires YYYY-MM-DD
```

Replace `YYYY-MM-DD` with a future date, at most 365 days ahead; more than 90 days
prints a warning. The owner and approver fields record your process; secguard does
not verify their identities.

Scopes use directory-aware globs. A detector rule scope must cover all rules
contributing to a combined finding. Partial coverage remains active and is
reported for review.

## 6. Check the guidance

```console
secguard playbooks list
secguard playbooks check --max-age-days 180
```

A stale playbook makes the freshness check fail. A review date records a
documentation review, not a test of revocation in your account.

## Custom rules

Catalog overrides are loaded only when explicitly passed:

```yaml
detectors:
  gitleaks:
    acme-token: generic-api-key
    acme-signing-key: jwt-signing-key
```

```console
secguard scan check --input gitleaks.json --rules .secguard/rules.yaml
```

Severity reductions produce warnings. Protect custom catalogs alongside the
waiver policy. See [adding-playbook.md](adding-playbook.md) for extension work.

## Troubleshooting

| Symptom | Next check |
| --- | --- |
| exit 2 with an unreadable report | confirm UTF-8, format and scanner completion; `>` in Windows PowerShell 5.1 writes UTF-16 |
| no report in the CI starter | configure and install the detector step |
| a partial waiver leaves a finding active | review every contributing rule |
| output refuses a linked directory | choose a regular destination in the checkout |
| exit 2 with conflicting outputs | choose distinct output paths and keep scanner reports, waivers and rules as inputs |
| an unmapped rule uses a generic playbook | identify the provider and add a reviewed mapping |
