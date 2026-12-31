"""Betterleaks adapter for 1.x JSON arrays and 2.x JSON or JSON Lines reports.

Producer execution stays outside secguard. The adapter reads rule, description,
location, commit and validation status. Secret, match context, captures,
component sets, identity and provider metadata are ignored.

A 2.x finding is renamed to the 1.x fields before it is built, so it gets the id
that this adapter gives it in a 1.x report. The 2.x ``match`` object is never
opened: beside the secret it holds ``fingerprint``, a SHA-256 of that secret.
Redaction keeps the digest, and anyone holding it can confirm a guessed value.

A 2.x report also has to show that its scan ended normally. An interrupted scan
that had found nothing yet would otherwise pass the gate.
"""

from __future__ import annotations

import re
from typing import Any

from secguard.core.catalog import RuleCatalog
from secguard.core.detectors.base import load_json, positive_int, require_mapping
from secguard.core.detectors.gitleaks import _build
from secguard.core.detectors.trufflehog import split_json_lines
from secguard.core.findings import FindingDocument, FindingParseError
from secguard.core.redaction import sanitize_commit

SCANNER_NAME = "betterleaks"
SCHEMA_VERSION = "1"
# Findings from containers, code hosts, buckets and URLs can share a path without coming
# from the same place, and secguard would merge them. On standard input, a patch that
# Betterleaks does not recognize ends as a complete scan without findings.
SUPPORTED_SOURCES = ("filesystem", "git")
# --redact masks every captured value, such as a user name or `http`, wherever it occurs
# in a finding: with REDACTED or, for a percentage, with a prefix and `...`. A masked rule
# loses its severity, and masked paths look equal.
MASKED = re.compile(r"REDACTED|\.\.\.")
# Route files have three dots of their own: `[...slug]`, `[[...slug]]`, `[...].ts`, `(...)photo`.
# `(...)` alone is a masked `(admin)` or `(app)`, so the rest of each form is required. The
# name after the dots is kept and checked: `[...nextauth]` can arrive as `[...REDACTED]`.
ROUTE = re.compile(r"(?<![^/])(?:\[\[?\.\.\.([^\]/]+)\]|\[\.\.\.\](?=\.\w)|\(\.\.\.\)(?=[^/.]))")
_STATUS_FLAGS = {
    "": None,
    "valid": True,
    "invalid": False,
    "revoked": False,
    "unknown": None,
    "error": None,
    "needs_validation": None,
}


def looks_like_betterleaks_2x(content: Any) -> bool:
    """Return whether parsed JSON looks like a 2.x report or one of its lines."""
    first = content[0] if isinstance(content, list) and content else content
    return (
        isinstance(first, dict)
        and "schema_version" in first
        and any(key in first for key in ("findings", "finding", "scan"))
    )


def parse_report(text: str, *, source: str, catalog: RuleCatalog) -> FindingDocument:
    """Parse a Betterleaks 1.x or 2.x report into canonical findings."""
    is_1x = text.lstrip().startswith("[")
    entries = load_json(text, source=source) if is_1x else _completed_scan(text, source=source)
    findings = []
    for index, item in enumerate(entries):
        entry = require_mapping(item, source=source, index=index)
        if not is_1x:
            entry = _as_1x(entry, source=source, index=index)
        status = entry.get("ValidationStatus", "")
        if not isinstance(status, str) or status not in _STATUS_FLAGS:
            raise FindingParseError(f"{source}: entry {index}: unsupported validation status")
        findings.append(
            _build(
                entry, source, index, catalog, scanner=SCANNER_NAME, verified=_STATUS_FLAGS[status]
            )
        )
    return FindingDocument(findings=findings)


def _completed_scan(text: str, *, source: str) -> list[Any]:
    """Return the findings of a 2.x report only when its scan record accounts for them."""
    findings: list[Any] = []
    scan: Any = None
    foreign = False
    for record in _records(text, source=source):
        if not isinstance(record, dict) or record.get("schema_version") != SCHEMA_VERSION:
            raise FindingParseError(
                f"{source}: expected a Betterleaks 1.x JSON array "
                f'or a 2.x report with schema_version "{SCHEMA_VERSION}"'
            )
        if scan is not None:
            raise FindingParseError(
                f"{source}: content after the final scan record; pass each report separately"
            )
        listed = record.get("findings", [])
        if not isinstance(listed, list):
            raise FindingParseError(f"{source}: findings must be a JSON array")
        found = [*listed, *([record["finding"]] if "finding" in record else [])]
        findings.extend(found)
        scan = record.get("scan")
        # `betterleaks validate --jsonl` writes a credential report with this schema version too.
        # Unknown fields are ignored: Betterleaks adds them without a new schema version.
        foreign = foreign or (scan is None and not found)

    if not isinstance(scan, dict):
        raise FindingParseError(f"{source}: no scan record; the report may be cut short")
    if foreign:
        raise FindingParseError(
            f"{source}: a record is neither a finding nor the scan; "
            "pass only the report of one scan"
        )
    if scan.get("state") != "complete":
        raise FindingParseError(f"{source}: the scan did not complete; run Betterleaks again")
    origin = scan.get("source")
    if not isinstance(origin, dict) or origin.get("type") not in SUPPORTED_SOURCES:
        raise FindingParseError(
            f"{source}: only filesystem and git scans of Betterleaks 2.x are supported"
        )
    count = scan.get("num_findings")
    if isinstance(count, bool) or count != len(findings):
        raise FindingParseError(
            f"{source}: the scan record counts a different number of findings than the report holds"
        )
    return findings


def _records(text: str, *, source: str) -> list[Any]:
    """Load a JSON envelope as one record, or JSON Lines as one record per line."""
    first, *rest = split_json_lines(text)
    try:
        records = [load_json(first, source=source)]
    except FindingParseError:
        # The first line of an indented envelope is not JSON on its own.
        return [load_json(text, source=source)]
    for number, line in enumerate(rest, start=2):
        records.append(load_json(line, source=f"{source} record {number}"))
    return records


def _as_1x(finding: dict[str, Any], *, source: str, index: int) -> dict[str, Any]:
    """Rename the 2.x fields secguard reads to the names 1.x gave them."""

    def section(name: str) -> dict[str, Any]:
        value = finding.get(name, {})
        if not isinstance(value, dict):
            raise FindingParseError(f"{source}: entry {index}: {name} must be a JSON object")
        return value

    location, attributes = section("location"), section("attributes")
    rule, path, commit = finding.get("rule_id"), location.get("path"), attributes.get("git.sha")
    # A masked attribute name matters only when it may have been the commit's.
    identity = (rule, path, commit or " ".join(attributes))
    if any(isinstance(text, str) and MASKED.search(ROUTE.sub(r"\1", text)) for text in identity):
        raise FindingParseError(
            f"{source}: entry {index}: its rule, path or commit looks masked by --redact; "
            "scan again with --silent and without --redact, and keep that report private "
            "(a real name with REDACTED or three dots is refused too)"
        )
    commit, line = sanitize_commit(commit), positive_int(location.get("start_line"))
    fingerprint = None
    if isinstance(rule, str) and isinstance(path, str):
        # `betterleaks fs .` writes `./src/app.py` where 1.x wrote `src/app.py`.
        path = path.removeprefix("./")
        # 2.x dropped the location fingerprint that 1.x wrote and finding ids come from.
        fingerprint = f"{path}:{rule}:{line or 0}"
        if commit:
            fingerprint = f"{commit}:{fingerprint}"
    return {
        "RuleID": rule,
        "Description": finding.get("description"),
        "File": path,
        "StartLine": line,
        "StartColumn": location.get("start_column"),
        "Commit": commit,
        "Fingerprint": fingerprint,
        "ValidationStatus": section("analysis").get("status", ""),
    }
