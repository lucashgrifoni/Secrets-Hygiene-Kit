"""Typer application for the secguard command-line interface.

Exit codes are stable across commands so CI can rely on them:

- ``0`` the check passed
- ``1`` the check failed on purpose (expired waiver, blocking finding, stale playbook)
- ``2`` the input was missing, malformed, or rejected by policy
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
from datetime import UTC, date, datetime
from functools import wraps
from importlib import resources
from pathlib import Path
from typing import Annotated

import typer

from secguard import __version__
from secguard.core import report as report_renderer
from secguard.core.catalog import (
    LOCAL_CATALOG_PATH,
    CatalogError,
    RuleCatalog,
    load_catalog,
    severity_rank,
)
from secguard.core.detectors import SUPPORTED_FORMATS, is_empty_report, load_reports
from secguard.core.findings import FindingDocument, FindingError, load_synthetic_scan_file
from secguard.core.incident import render_incident
from secguard.core.metadata import (
    metadata_mode,
    minimize_catalog,
    minimize_findings,
    minimize_waivers,
    minimizing_metadata,
)
from secguard.core.playbooks import (
    DEFAULT_MAX_AGE_DAYS,
    PlaybookError,
    load_all,
    load_playbook,
    stale_playbooks,
)
from secguard.core.policy_consumers import build_defectdojo_report, build_opa_input
from secguard.core.reconcile import EXIT_GATE_FAILED, FAIL_ON_CHOICES, ScanOutcome, reconcile
from secguard.core.redaction import escape_runner_commands, sanitize_text, single_line
from secguard.core.remediation import build_remediation_document, serialize_remediation_document
from secguard.core.sarif import build_sarif, waiver_summary
from secguard.core.scaffold import CiProvider, InitError, initialize_project
from secguard.core.waivers import (
    WaiverDocument,
    WaiverError,
    add_waiver,
    load_waiver_file,
    load_waiver_file_or_empty,
)
from secguard.core.writing import (
    UnsafeWriteError,
    assert_output_paths,
    verify_output_manifest,
    write_outputs,
)

DEFAULT_WAIVER_FILE = Path(".secguard/waivers.yaml")
EXIT_INPUT_ERROR = 2

# The audited pre-commit bypass. Local prevention only; the CI gate ignores it.
OVERRIDE_ENV = "SECGUARD_OVERRIDE"
OVERRIDE_REASON_ENV = "SECGUARD_OVERRIDE_REASON"
MIN_OVERRIDE_REASON_LENGTH = 12

FAIL_ON_HELP = f"Blocking severity threshold: {', '.join(FAIL_ON_CHOICES)}."
RULES_HELP = (
    "Local rule catalog merged over the packaged one, conventionally "
    f"{LOCAL_CATALOG_PATH.as_posix()}. Never loaded implicitly: an override can "
    "lower a severity, so adopting one is the workflow author's decision."
)

app = typer.Typer(
    help=(
        "Secret hygiene kit: normalize detector reports, apply the waiver lifecycle, "
        "and print the response playbook. secguard never runs a scanner and never "
        "rotates or revokes a credential."
    ),
    no_args_is_help=True,
)
waivers_app = typer.Typer(
    help="Inspect, validate, and extend secguard waiver files.",
    no_args_is_help=True,
)
scan_app = typer.Typer(help="Normalize and gate scanner reports.", no_args_is_help=True)
playbooks_app = typer.Typer(help="Inspect packaged remediation playbooks.", no_args_is_help=True)
incident_app = typer.Typer(help="Start a guided leak response.", no_args_is_help=True)
policy_app = typer.Typer(help="Inspect the packaged OPA example policy.", no_args_is_help=True)

app.add_typer(waivers_app, name="waivers")
app.add_typer(scan_app, name="scan")
app.add_typer(playbooks_app, name="playbooks")
app.add_typer(incident_app, name="incident")
app.add_typer(policy_app, name="policy")


def main() -> None:
    """Console script entry point."""
    use_utf8_output()
    # Windows Click expands globs in argv against the working directory before
    # parsing. `--path 'tests/fixtures/**'` would then be rewritten to whatever
    # happened to match: one hit becomes a literal directory the operator never
    # approved, several become "unexpected extra arguments". A waiver scope is a
    # pattern, not a file list, so argv is taken literally on every platform.
    app(windows_expand_args=False)


def use_utf8_output() -> None:
    """Write UTF-8 with LF line endings on every platform.

    A redirected stream on Windows defaults to the ANSI code page, so
    `secguard playbooks show generic-private-key > playbook.md` produced a file
    that is not valid UTF-8 — for a document a responder attaches to an incident
    record. Files written through `--output` were already UTF-8; this makes the
    redirect path agree with them.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        # A detached or already-wrapped stream cannot be reconfigured, and that
        # is not worth failing a scan over.
        with contextlib.suppress(OSError, ValueError):
            reconfigure(encoding="utf-8", newline="\n")


# --------------------------------------------------------------------------- helpers


def _echo(text: str, *, nl: bool = True) -> None:
    """Print text that a report, a waiver file or the command line can supply."""
    typer.echo(escape_runner_commands(text), nl=nl)


def _message(text: str) -> str:
    """Keep a message on one line: a file name can hold line breaks and color codes."""
    return escape_runner_commands(single_line(text))


def _fail(message: str, code: int = EXIT_INPUT_ERROR) -> typer.Exit:
    if minimizing_metadata():
        message = "processing failed with metadata minimized; inspect arguments and inputs locally"
    typer.secho(_message(message), err=True, fg=typer.colors.RED)
    return typer.Exit(code=code)


def _note(message: str, *, constant: bool = False) -> None:
    """Print a notice. Metadata minimization keeps a constant one, which has no caller text."""
    if minimizing_metadata() and not constant:
        message = "warning: input or catalog requires review (details omitted by metadata policy)"
    typer.secho(_message(message), err=True, fg=typer.colors.YELLOW)


def _metadata_command(function):
    """Scope an explicitly selected projection to one invocation, including diagnostics."""

    @wraps(function)
    def invoke(*args, **kwargs):
        with metadata_mode(kwargs.get("minimize_metadata", False)):
            return function(*args, **kwargs)

    return invoke


def _written(path: Path) -> None:
    name = "output" if minimizing_metadata() else _message(path.as_posix())
    typer.echo(f"wrote\t{name}", err=True)


def _parse_today(today: str | None) -> date:
    if today is None:
        return datetime.now(UTC).date()

    try:
        return date.fromisoformat(today)
    except ValueError as exc:
        raise typer.BadParameter("expected ISO date in YYYY-MM-DD format") from exc


def _parse_expiry(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise typer.BadParameter("expected ISO date in YYYY-MM-DD format") from exc


def _load_catalog(rules: Path | None) -> RuleCatalog:
    """Load the packaged catalog, merging a local override only when asked.

    A local catalog is never picked up implicitly. It lives inside the scanned
    checkout, and the packaged workflow runs on `pull_request`, so its content
    is supplied by whoever opened the pull request. A catalog can lower a
    severity, and a severity below the threshold is a finding that does not
    block — so auto-loading it would let one added file turn BLOCK into PASS,
    with none of the waiver lifecycle's owner, approver, or expiry.

    Requiring `--rules` keeps that decision with whoever wrote the workflow.
    """
    try:
        catalog = load_catalog(rules)
    except CatalogError as exc:
        raise _fail(str(exc)) from exc
    except OSError as exc:
        raise _fail(f"cannot access rule catalog: {exc}") from exc

    if rules is not None:
        _warn_about_downgrades(catalog)
        _warn_about_missing_playbooks(catalog)

    return minimize_catalog(catalog)


def _warn_about_missing_playbooks(catalog: RuleCatalog) -> None:
    """Name secret types whose playbook is not installed.

    The catalog validates that a playbook slug is well formed, not that it
    exists. A finding routed to a missing playbook still prints
    `secguard incident start --secret-type X` on the gate summary, and that
    command fails — mid-incident, which is the worst possible moment to
    discover a typo in a config file.
    """
    try:
        installed = {playbook.slug for playbook in load_all()}
    except PlaybookError:  # pragma: no cover - the playbooks check reports this properly
        return

    missing = sorted(
        {
            definition.playbook
            for definition in catalog.secret_types.values()
            if definition.playbook not in installed
        }
    )
    if missing:
        _note(
            f"the rule override routes to {len(missing)} playbook(s) that are not installed: "
            f"{', '.join(missing)}. `secguard incident start` will fail for those secret types."
        )


def _warn_about_downgrades(catalog: RuleCatalog) -> None:
    """Name every way an override lowers the severity a finding would actually get.

    An override is a legitimate feature, and lowering a severity is a legitimate
    use of it. What is not legitimate is doing so invisibly: the reviewer of a
    passing gate deserves to know the threshold was met by re-rating rather than
    by remediation.

    Comparing secret-type defaults alone was not enough, and the gap was the
    whole point of the warning. A catalog can lower what a rule resolves to in
    four ways, and three of them left that default untouched: a per-rule
    `severity:`, a remap to a different secret type that happens to be milder,
    and a remap to a brand-new mild type. Each one flipped BLOCK to PASS in
    silence. So the comparison runs on the *resolved* classification of every
    detector rule in the merged catalog. It has each packaged rule, or the entry
    that replaced it.
    """
    packaged = load_catalog()
    lowered: set[str] = set()

    before_fallback = packaged.secret_types[packaged.fallback_secret_type]
    after_fallback = catalog.secret_types[catalog.fallback_secret_type]
    if severity_rank(after_fallback.severity) < severity_rank(before_fallback.severity):
        lowered.add(f"fallback {before_fallback.severity}->{after_fallback.severity}")

    for scanner, rules in catalog.detectors.items():
        for rule_id in rules:
            before = packaged.classify(scanner, rule_id)
            after = catalog.classify(scanner, rule_id)
            if severity_rank(after.severity) < severity_rank(before.severity):
                lowered.add(
                    f"{scanner}:{rule_id} {before.severity}->{after.severity}"
                    + (
                        f" (now {after.secret_type})"
                        if after.secret_type != before.secret_type
                        else ""
                    )
                )

    # A secret type nothing currently maps to can still be lowered, and a rule
    # added later would inherit it.
    for name, definition in catalog.secret_types.items():
        packaged_definition = packaged.secret_types.get(name)
        if packaged_definition and severity_rank(definition.severity) < severity_rank(
            packaged_definition.severity
        ):
            lowered.add(f"{name} {packaged_definition.severity}->{definition.severity}")

    if lowered:
        _note(
            f"the rule override lowers {len(lowered)} severity value(s): "
            + ", ".join(sorted(lowered))
        )


def _audited_override(allow: bool, *, bypassing: str) -> bool:
    """Return whether an audited local bypass applies, failing if it is unjustified.

    The spec's prevention layer needs an escape hatch a developer can reach at
    2am without deleting the hook, but an unexplained bypass is indistinguishable
    from a broken check. So the reason is mandatory, the finding is still printed
    before the bypass is granted, and the record names who allowed what.

    Only commands that opt in with `--allow-override` consult this, and only the
    packaged pre-commit hooks pass that flag. `scan check` never does: a CI gate
    an environment variable can switch off is not a gate.
    """
    if not allow or os.environ.get(OVERRIDE_ENV) != "1":
        return False

    reason = sanitize_text(os.environ.get(OVERRIDE_REASON_ENV, ""), max_length=200)
    if len(reason) < MIN_OVERRIDE_REASON_LENGTH:
        raise _fail(
            f"{OVERRIDE_ENV}=1 needs {OVERRIDE_REASON_ENV} set to at least "
            f"{MIN_OVERRIDE_REASON_LENGTH} characters explaining why this commit "
            "cannot wait for the check to pass"
        )

    _note(
        f"OVERRIDE: {bypassing} was bypassed on "
        f"{datetime.now(UTC).date().isoformat()} because: {reason}"
    )
    _note("Record this in the commit message. The check still fails in CI.")
    return True


def _load_waivers(file: Path, *, required: bool) -> WaiverDocument:
    try:
        if required:
            return minimize_waivers(load_waiver_file(file))
        if not file.exists():
            # Only the default path is optional.
            _note(
                f"no waiver file at {DEFAULT_WAIVER_FILE.as_posix()}; continuing with zero waivers",
                constant=True,
            )
        return minimize_waivers(load_waiver_file_or_empty(file))
    except WaiverError as exc:
        raise _fail(str(exc)) from exc
    except OSError as exc:
        raise _fail(f"cannot access waiver file: {exc}") from exc


def _load_findings(
    inputs: list[Path],
    report_format: str,
    catalog: RuleCatalog,
) -> FindingDocument:
    try:
        findings = minimize_findings(
            load_reports(inputs, report_format=report_format, catalog=catalog)  # type: ignore[arg-type]
        )
    except FindingError as exc:
        raise _fail(str(exc)) from exc
    except OSError as exc:
        raise _fail(f"cannot access scanner report: {exc}") from exc

    # Some formats refuse an empty file, so it counts as zero findings only from here on.
    empty = [path for path in inputs if is_empty_report(path)]
    for path in empty:
        _note(
            f"{path.as_posix()} is empty; treating it as zero findings. "
            "A detector that failed to run leaves the same file behind."
        )

    # One empty report is normal: a clean trufflehog run writes JSON Lines with
    # no lines. Every report empty is still legitimate for a trufflehog-only
    # setup, so it cannot fail the run, but it is also what a whole detector
    # stage that never executed looks like — and that deserves more than one
    # line among several.
    if empty and len(empty) == len(inputs):
        _note(
            f"every one of the {len(inputs)} report(s) was empty, so nothing was actually "
            "examined. That is expected only if every detector you ran found nothing and "
            "writes JSON Lines. Confirm the detector step ran and wrote where you think."
        )

    return findings


def _preflight_outputs(outputs: list[Path | None], protected: list[Path]) -> None:
    """Reject predictable conflicts before changing any requested output."""
    try:
        assert_output_paths([path for path in outputs if path is not None], protected)
    except UnsafeWriteError as exc:
        raise _fail(str(exc)) from exc
    except OSError as exc:
        raise _fail(f"cannot validate output paths: {exc}") from exc


def _write_output(path: Path, content: str) -> None:
    try:
        write_outputs([(path, content)])
    except UnsafeWriteError as exc:
        raise _fail(str(exc)) from exc
    except OSError as exc:
        raise _fail(f"cannot write {path.as_posix()}: {exc}") from exc

    _written(path)


def _require_inputs(inputs: list[Path] | None) -> list[Path]:
    if not inputs:
        raise _fail(
            "at least one --input scanner report is required; "
            f"supported formats: {', '.join(SUPPORTED_FORMATS)}"
        )
    return inputs


def _dump_json(payload: object) -> str:
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


# --------------------------------------------------------------------------- top level


@app.command("version")
def show_version() -> None:
    """Print the secguard version."""
    typer.echo(__version__)


@app.command("init")
def init_project(
    destination: Annotated[
        Path,
        typer.Argument(help="Directory that will receive secguard starter files."),
    ] = Path("."),
    ci: Annotated[
        CiProvider,
        typer.Option("--ci", help="Which CI starter workflow to create."),
    ] = CiProvider.github,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Show planned file actions without writing anything."),
    ] = False,
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite existing secguard starter files."),
    ] = False,
) -> None:
    """Create local secguard waiver, pre-commit, and CI starter files."""
    try:
        results = initialize_project(destination, ci=ci, dry_run=dry_run, force=force)
    except InitError as exc:
        raise _fail(str(exc)) from exc
    except OSError as exc:
        raise _fail(f"cannot access scaffold destination: {exc}") from exc

    for result in results:
        typer.echo(f"{result.action}\t{result.destination.as_posix()}")


@app.command("report")
@_metadata_command
def render_report_command(
    inputs: Annotated[
        list[Path] | None,
        typer.Option("--input", "-i", help="Scanner report file. Repeat to merge reports."),
    ] = None,
    report_format: Annotated[
        str,
        typer.Option("--format", help="Report format, or `auto` to infer it from structure."),
    ] = "auto",
    waiver_file: Annotated[
        Path | None,
        typer.Option(
            "--waivers", help="Required when selected. Default .secguard/waivers.yaml is optional."
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write Markdown here instead of stdout."),
    ] = None,
    rules: Annotated[
        Path | None,
        typer.Option("--rules", help=RULES_HELP),
    ] = None,
    today: Annotated[
        str | None,
        typer.Option("--today", help="Override the current date for deterministic output."),
    ] = None,
    minimize_metadata: Annotated[
        bool,
        typer.Option(
            "--minimize-metadata", help="Omit caller prose; retain identity and location fields."
        ),
    ] = False,
) -> None:
    """Render a Markdown scan report without failing the build."""
    resolved_inputs = _require_inputs(inputs)
    resolved_waivers = waiver_file if waiver_file is not None else DEFAULT_WAIVER_FILE
    _preflight_outputs([output], [*resolved_inputs, resolved_waivers, *([rules] if rules else [])])
    catalog = _load_catalog(rules)
    check_date = _parse_today(today)

    outcome = reconcile(
        _load_findings(resolved_inputs, report_format, catalog),
        _load_waivers(resolved_waivers, required=waiver_file is not None),
        today=check_date,
        fail_on="none",
    )
    markdown = report_renderer.render_report(outcome, generated_on=check_date, version=__version__)

    if output is None:
        _echo(markdown, nl=False)
    else:
        _write_output(output, markdown)


# --------------------------------------------------------------------------- scan


@scan_app.command("check")
@_metadata_command
def scan_check(
    inputs: Annotated[
        list[Path] | None,
        typer.Option("--input", "-i", help="Scanner report file. Repeat to merge reports."),
    ] = None,
    report_format: Annotated[
        str,
        typer.Option("--format", help="Report format, or `auto` to infer it from structure."),
    ] = "auto",
    waiver_file: Annotated[
        Path | None,
        typer.Option(
            "--waivers", help="Required when selected. Default .secguard/waivers.yaml is optional."
        ),
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option("--fail-on", help=FAIL_ON_HELP),
    ] = "high",
    json_output: Annotated[
        Path | None,
        typer.Option("--json", help="Write the canonical finding document here."),
    ] = None,
    sarif_output: Annotated[
        Path | None,
        typer.Option("--sarif", help="Write a SARIF 2.1.0 log here."),
    ] = None,
    markdown_output: Annotated[
        Path | None,
        typer.Option("--markdown", help="Write the full Markdown report here."),
    ] = None,
    comment_output: Annotated[
        Path | None,
        typer.Option("--pr-comment", help="Write a compact pull-request comment here."),
    ] = None,
    remediation_output: Annotated[
        Path | None,
        typer.Option("--remediation", help="Write an active-only remediation exchange here."),
    ] = None,
    opa_output: Annotated[
        Path | None,
        typer.Option("--opa-input", help="Write a versioned reconciled snapshot for OPA."),
    ] = None,
    defectdojo_output: Annotated[
        Path | None,
        typer.Option(
            "--defectdojo", help="Write active findings as DefectDojo Generic Findings Import."
        ),
    ] = None,
    output_manifest: Annotated[
        Path | None,
        typer.Option("--output-manifest", help="Publish a checksummed completion marker last."),
    ] = None,
    minimize_metadata: Annotated[
        bool,
        typer.Option(
            "--minimize-metadata", help="Omit caller prose; retain identity and location fields."
        ),
    ] = False,
    repository: Annotated[
        str | None,
        typer.Option("--repository", help="Owner/name for --remediation; explicitly required."),
    ] = None,
    rules: Annotated[
        Path | None,
        typer.Option("--rules", help=RULES_HELP),
    ] = None,
    today: Annotated[
        str | None,
        typer.Option("--today", help="Override the current date for deterministic checks."),
    ] = None,
) -> None:
    """Reconcile scanner reports against waivers and fail when the gate blocks."""
    if fail_on not in FAIL_ON_CHOICES:
        raise typer.BadParameter(f"--fail-on must be one of: {', '.join(FAIL_ON_CHOICES)}")
    if (remediation_output is None) != (repository is None):
        raise typer.BadParameter("--remediation and --repository must be provided together")

    resolved_inputs = _require_inputs(inputs)
    resolved_waivers = waiver_file if waiver_file is not None else DEFAULT_WAIVER_FILE
    _preflight_outputs(
        [
            json_output,
            sarif_output,
            markdown_output,
            comment_output,
            remediation_output,
            opa_output,
            defectdojo_output,
            output_manifest,
        ],
        [*resolved_inputs, resolved_waivers, *([rules] if rules else [])],
    )
    if output_manifest is not None and not any(
        [
            json_output,
            sarif_output,
            markdown_output,
            comment_output,
            remediation_output,
            opa_output,
            defectdojo_output,
        ]
    ):
        raise typer.BadParameter("--output-manifest requires at least one file export")
    catalog = _load_catalog(rules)
    check_date = _parse_today(today)

    outcome = reconcile(
        _load_findings(resolved_inputs, report_format, catalog),
        _load_waivers(resolved_waivers, required=waiver_file is not None),
        today=check_date,
        fail_on=fail_on,
    )

    remediation_content = None
    if remediation_output is not None:
        try:
            remediation_document = build_remediation_document(
                outcome, repository=repository or "", version=__version__
            )
            remediation_content = serialize_remediation_document(remediation_document)
        except FindingError as exc:
            raise _fail(str(exc)) from exc

    try:
        opa_content = (
            _dump_json(build_opa_input(outcome, version=__version__)) if opa_output else None
        )
        dojo_content = (
            _dump_json(build_defectdojo_report(outcome, version=__version__))
            if defectdojo_output
            else None
        )
    except FindingError as exc:
        raise _fail(str(exc)) from exc

    # Render every selected artifact before the first destination is replaced.
    outputs: list[tuple[Path, str]] = []
    if json_output is not None:
        outputs.append(
            (json_output, _dump_json(outcome.document().model_dump(mode="json", by_alias=True)))
        )
    if sarif_output is not None:
        outputs.append(
            (sarif_output, _dump_json(build_sarif(outcome, catalog=catalog, version=__version__)))
        )
    if markdown_output is not None:
        outputs.append(
            (
                markdown_output,
                report_renderer.render_report(
                    outcome, generated_on=check_date, version=__version__
                ),
            )
        )
    if comment_output is not None:
        outputs.append(
            (comment_output, report_renderer.render_pr_comment(outcome, generated_on=check_date))
        )
    if remediation_output is not None and remediation_content is not None:
        outputs.append((remediation_output, remediation_content))
    if opa_output is not None and opa_content is not None:
        outputs.append((opa_output, opa_content))
    if defectdojo_output is not None and dojo_content is not None:
        outputs.append((defectdojo_output, dojo_content))
    try:
        write_outputs(outputs, manifest=output_manifest, gate="BLOCK" if outcome.failed else "PASS")
    except (OSError, UnsafeWriteError) as exc:
        raise _fail("; ".join([f"cannot publish output set: {exc}", *exc.__notes__])) from exc
    for path, _ in outputs:
        _written(path)
    if output_manifest is not None:
        _written(output_manifest)

    _print_scan_summary(outcome, check_date)

    if outcome.failed:
        raise typer.Exit(code=EXIT_GATE_FAILED)


@scan_app.command("verify-outputs")
def verify_outputs(
    manifest: Annotated[Path, typer.Option("--manifest", help="Completion marker to verify.")],
) -> None:
    """Check export completeness and hashes; a preserved BLOCK is still a valid set."""
    try:
        document = verify_output_manifest(manifest)
    except (OSError, ValueError, UnsafeWriteError) as exc:  # ValueError: CONOUT$ on Windows
        raise _fail(f"output verification failed: {exc}; regenerate all requested exports") from exc
    typer.echo(f"complete: {len(document['artifacts'])} artifact(s); gate={document['gate']}")


@policy_app.command("show")
def show_example_policy(
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the Rego example here.")
    ] = None,
) -> None:
    """Print an offline Rego v1 example that can only strengthen the secguard gate."""
    _preflight_outputs([output], [])
    policy = (
        resources.files("secguard").joinpath("templates/secguard.rego").read_text(encoding="utf-8")
    )
    if output is None:
        typer.echo(policy, nl=False)
    else:
        _write_output(output, policy)


def _print_scan_summary(outcome: ScanOutcome, check_date: date) -> None:
    typer.echo(
        f"{len(outcome.results)} finding(s): {len(outcome.active)} active, "
        f"{len(outcome.waived)} waived, threshold={outcome.fail_on}, "
        f"date={check_date.isoformat()}"
    )

    for result in outcome.active:
        finding = result.finding
        location = f"{finding.path}:{finding.line}" if finding.line else finding.path
        suffix = f" expired-waiver={result.expired_waiver_id}" if result.expired_waiver_id else ""
        verified = (
            f" verified=detector:{str(finding.verified).lower()}"
            if finding.verified is not None
            else " verified=not-reported"
        )
        # A merged finding shows every rule that contributed, because a waiver
        # has to cover all of them before it suppresses anything.
        also = (
            f"\talso={','.join(finding.corroborated_rules)}" if finding.corroborated_rules else ""
        )
        # A guessed classification has to look different from a confident one
        # here, not only in the JSON. This line is what a responder reads first.
        mapping = "\tmapping=fallback" if finding.mapping == "fallback" else ""
        _echo(
            f"- {finding.severity}\t{finding.secret_type}\t{location}\t"
            f"rule={finding.rule}{also}\tplaybook={finding.playbook}{mapping}{verified}{suffix}"
        )

    for waiver in outcome.expired_waivers:
        _echo(f"- expired-waiver\t{waiver_summary(waiver)}")

    narrowed = {waiver.id for waiver in outcome.narrowed_waivers}
    for waiver in outcome.unused_waivers:
        reason = (
            "\tcovers only one detector of a finding several reported; widen it to secret-type:"
            if waiver.id in narrowed
            else ""
        )
        _echo(f"- unused-waiver\t{waiver.id} rule={waiver.rule} path={waiver.path}{reason}")

    unused_ids = {waiver.id for waiver in outcome.unused_waivers}
    for waiver in outcome.narrowed_waivers:
        if waiver.id not in unused_ids:
            _echo(
                f"- partial-waiver\t{waiver.id} rule={waiver.rule} path={waiver.path}"
                "\tcovers only part of a corroborated finding; review secret-type: scope"
            )

    if outcome.failed:
        reasons = []
        if outcome.blocking:
            reasons.append(f"{len(outcome.blocking)} finding(s) at or above {outcome.fail_on}")
        if outcome.expired_waivers:
            reasons.append(f"{len(outcome.expired_waivers)} expired waiver(s)")
        typer.secho(f"BLOCK: {'; '.join(reasons)}", fg=typer.colors.RED)
    else:
        typer.secho("PASS: no blocking finding and no expired waiver.", fg=typer.colors.GREEN)


@scan_app.command("normalize")
@_metadata_command
def normalize_scan(
    inputs: Annotated[
        list[Path] | None,
        typer.Option("--input", "-i", help="Scanner report file. Repeat to merge reports."),
    ] = None,
    report_format: Annotated[
        str,
        typer.Option("--format", help="Report format, or `auto` to infer it from structure."),
    ] = "auto",
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write canonical JSON here instead of stdout."),
    ] = None,
    minimize_metadata: Annotated[
        bool,
        typer.Option(
            "--minimize-metadata", help="Omit caller prose; retain identity and location fields."
        ),
    ] = False,
    rules: Annotated[
        Path | None,
        typer.Option("--rules", help=RULES_HELP),
    ] = None,
) -> None:
    """Normalize and combine scanner reports without evaluating waivers."""
    resolved_inputs = _require_inputs(inputs)
    _preflight_outputs([output], [*resolved_inputs, *([rules] if rules else [])])
    catalog = _load_catalog(rules)
    document = _load_findings(resolved_inputs, report_format, catalog)
    payload = _dump_json(document.model_dump(mode="json", by_alias=True))

    if output is None:
        # JSON has its own escape: `\u0023` is "#", so the data stays the same.
        typer.echo(payload.replace("##", "#\\u0023"), nl=False)
    else:
        _write_output(output, payload)


# --------------------------------------------------------------------------- waivers


@waivers_app.command("check")
def check_waivers(
    file: Annotated[
        Path,
        typer.Option("--file", "-f", help="Path to a secguard waiver YAML file."),
    ] = DEFAULT_WAIVER_FILE,
    today: Annotated[
        str | None,
        typer.Option("--today", help="Override current date for deterministic checks."),
    ] = None,
    allow_override: Annotated[
        bool,
        typer.Option(
            "--allow-override",
            help=(
                f"Honor an audited local bypass: {OVERRIDE_ENV}=1 plus "
                f"{OVERRIDE_REASON_ENV}. For pre-commit only; never pass this in CI."
            ),
        ),
    ] = False,
) -> None:
    """Fail when any waiver is expired."""
    document = _load_waivers(file, required=True)
    check_date = _parse_today(today)
    expired = document.expired(check_date)

    if expired:
        typer.echo(f"{len(expired)} expired waiver(s) found as of {check_date.isoformat()}:")
        for waiver in expired:
            _echo(
                f"- {waiver.id} rule={waiver.rule} path={waiver.path} "
                f"expires_at={waiver.expires_at.isoformat()} owner={waiver.owner}"
            )
        # Printed first, then bypassed: a developer who overrides still sees
        # exactly what they are carrying past the hook.
        if _audited_override(allow_override, bypassing="the waiver expiry check"):
            return
        raise typer.Exit(code=EXIT_GATE_FAILED)

    typer.echo(f"All {len(document.waivers)} waiver(s) are active as of {check_date.isoformat()}.")


@waivers_app.command("list")
def list_waivers(
    file: Annotated[
        Path,
        typer.Option("--file", "-f", help="Path to a secguard waiver YAML file."),
    ] = DEFAULT_WAIVER_FILE,
    today: Annotated[
        str | None,
        typer.Option("--today", help="Override current date for deterministic status output."),
    ] = None,
) -> None:
    """List waiver metadata without printing detector match values."""
    document = _load_waivers(file, required=True)
    check_date = _parse_today(today)

    if not document.waivers:
        typer.echo("No waivers defined.")
        return

    for waiver in document.waivers:
        status = "expired" if waiver.is_expired(check_date) else "active"
        _echo(
            f"{waiver.id}\t{status}\t{waiver.rule}\t{waiver.path}\t"
            f"expires_at={waiver.expires_at.isoformat()}\towner={waiver.owner}"
        )


@waivers_app.command("add")
def add_waiver_command(
    rule: Annotated[
        str,
        typer.Option("--rule", help="Rule pattern, e.g. gitleaks:aws-access-token or gitleaks:*."),
    ],
    scope_path: Annotated[
        str,
        typer.Option("--path", help="Repository path or glob covered by the waiver."),
    ],
    reason: Annotated[
        str,
        typer.Option("--reason", help="Why the match is accepted. Never include the secret."),
    ],
    owner: Annotated[str, typer.Option("--owner", help="Accountable person or team.")],
    approver: Annotated[str, typer.Option("--approver", help="Who approved the exception.")],
    expires: Annotated[str, typer.Option("--expires", help="Expiry date in YYYY-MM-DD.")],
    file: Annotated[
        Path,
        typer.Option("--file", "-f", help="Waiver file to append to."),
    ] = DEFAULT_WAIVER_FILE,
    waiver_id: Annotated[
        str | None,
        typer.Option("--id", help="Explicit waiver id; generated sequentially when omitted."),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Validate without writing the file."),
    ] = False,
    today: Annotated[
        str | None,
        typer.Option("--today", help="Override current date for deterministic checks."),
    ] = None,
) -> None:
    """Append a validated, time-bound waiver to the waiver file."""
    try:
        waiver, warnings = add_waiver(
            file,
            rule=rule,
            scope_path=scope_path,
            reason=reason,
            owner=owner,
            approver=approver,
            expires_at=_parse_expiry(expires),
            today=_parse_today(today),
            waiver_id=waiver_id,
            dry_run=dry_run,
        )
    except WaiverError as exc:
        raise _fail(str(exc)) from exc
    except OSError as exc:
        raise _fail(f"cannot write waiver file: {exc}") from exc

    for warning in warnings:
        _note(f"warning: {warning}")

    action = "would-add" if dry_run else "added"
    _echo(
        f"{action}\t{waiver.id}\trule={waiver.rule}\tpath={waiver.path}\t"
        f"expires_at={waiver.expires_at.isoformat()}"
    )


# --------------------------------------------------------------------------- playbooks


@playbooks_app.command("list")
def list_playbooks(
    today: Annotated[
        str | None,
        typer.Option("--today", help="Override current date for freshness output."),
    ] = None,
    max_age_days: Annotated[
        int,
        typer.Option("--max-age-days", help="Review window before a playbook counts as stale."),
    ] = DEFAULT_MAX_AGE_DAYS,
) -> None:
    """List packaged playbooks with their vetted date and freshness."""
    check_date = _parse_today(today)

    for playbook in _load_playbooks():
        typer.echo(
            f"{playbook.slug}\t{playbook.freshness(check_date, max_age_days)}\t"
            f"vetted={playbook.vetted.isoformat()}\tage_days={playbook.age_days(check_date)}\t"
            f"{playbook.title}"
        )


@playbooks_app.command("show")
def show_playbook(
    slug: Annotated[str, typer.Argument(help="Playbook slug, e.g. aws-access-key.")],
) -> None:
    """Print one playbook."""
    try:
        playbook = load_playbook(slug)
    except PlaybookError as exc:
        raise _fail(str(exc)) from exc

    typer.echo(playbook.body)


@playbooks_app.command("check")
def check_playbooks(
    today: Annotated[
        str | None,
        typer.Option("--today", help="Override current date for deterministic checks."),
    ] = None,
    max_age_days: Annotated[
        int,
        typer.Option("--max-age-days", help="Review window before a playbook counts as stale."),
    ] = DEFAULT_MAX_AGE_DAYS,
    allow_override: Annotated[
        bool,
        typer.Option(
            "--allow-override",
            help=(
                f"Honor an audited local bypass: {OVERRIDE_ENV}=1 plus "
                f"{OVERRIDE_REASON_ENV}. For pre-commit only; never pass this in CI."
            ),
        ),
    ] = False,
) -> None:
    """Fail when a playbook has not been vetted inside the review window."""
    check_date = _parse_today(today)
    playbooks = _load_playbooks()
    stale = stale_playbooks(playbooks, today=check_date, max_age_days=max_age_days)

    if stale:
        typer.echo(
            f"{len(stale)} playbook(s) exceeded the {max_age_days}-day review window "
            f"as of {check_date.isoformat()}:"
        )
        for playbook in stale:
            typer.echo(
                f"- {playbook.slug} vetted={playbook.vetted.isoformat()} "
                f"age_days={playbook.age_days(check_date)}"
            )
        if _audited_override(allow_override, bypassing="the playbook freshness check"):
            return
        raise typer.Exit(code=EXIT_GATE_FAILED)

    typer.echo(
        f"All {len(playbooks)} playbook(s) were vetted within {max_age_days} days "
        f"as of {check_date.isoformat()}."
    )


def _load_playbooks():  # noqa: ANN202 - thin wrapper around the loader
    try:
        return load_all()
    except PlaybookError as exc:
        raise _fail(str(exc)) from exc


# --------------------------------------------------------------------------- incident


@incident_app.command("start")
def start_incident(
    secret_type: Annotated[
        str | None,
        typer.Option("--secret-type", help="Canonical secret type, e.g. aws-access-key."),
    ] = None,
    playbook_slug: Annotated[
        str | None,
        typer.Option("--playbook", help="Playbook slug when it differs from the secret type."),
    ] = None,
    leaked_via: Annotated[
        str | None,
        typer.Option("--leaked-via", help="Where the exposure happened, e.g. github-issue."),
    ] = None,
    reference: Annotated[
        str | None,
        typer.Option("--reference", help="Ticket, incident id, or finding id for traceability."),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the checklist here instead of stdout."),
    ] = None,
    rules: Annotated[
        Path | None,
        typer.Option("--rules", help=RULES_HELP),
    ] = None,
    max_age_days: Annotated[
        int,
        typer.Option("--max-age-days", help="Review window before a playbook counts as stale."),
    ] = DEFAULT_MAX_AGE_DAYS,
    today: Annotated[
        str | None,
        typer.Option("--today", help="Override the incident open date."),
    ] = None,
) -> None:
    """Print a tickable response checklist for one secret type."""
    if secret_type is None and playbook_slug is None:
        raise _fail("provide --secret-type or --playbook")

    catalog = _load_catalog(rules)
    resolved_slug = playbook_slug

    if resolved_slug is None and secret_type is not None:
        resolved_slug = catalog.playbook_for(secret_type)
        if resolved_slug is None:
            known = ", ".join(sorted(catalog.secret_types))
            raise _fail(f"unknown secret type: {secret_type}; known secret types: {known}")

    try:
        playbook = load_playbook(resolved_slug or "")
    except PlaybookError as exc:
        raise _fail(str(exc)) from exc

    checklist = render_incident(
        playbook,
        secret_type=secret_type or playbook.slug,
        opened_on=_parse_today(today),
        leaked_via=leaked_via,
        reference=reference,
        max_age_days=max_age_days,
    )

    if output is None:
        _echo(checklist, nl=False)
    else:
        _write_output(output, checklist)


__all__ = ["app", "load_synthetic_scan_file", "main", "use_utf8_output"]
