"""Betterleaks 2.x reports: versioned, explicit about completion, and carrying a secret digest.

Most reports are built here from the JSON Schema and the writer published with
2.0.3. Those under fixtures/betterleaks-2.0.3 were written by the executable.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from secguard.cli.app import app
from secguard.core.detectors import detect_format, load_report
from secguard.core.findings import FindingParseError

runner = CliRunner()
CANARY = "SECGUARD-BETTERLEAKS-CANARY"
# 2.x writes the SHA-256 of the secret beside it, and redaction keeps that digest.
DIGEST = hashlib.sha256(CANARY.encode("utf-8")).hexdigest()
COMMIT = "0123456789abcdef0123456789abcdef01234567"
CAPTURED_1X = Path(__file__).parent / "fixtures/betterleaks-1.9.0/positive.json"
CAPTURED_2X = Path(__file__).parent / "fixtures/betterleaks-2.0.3"
COMPLETE = {"state": "complete", "source": {"type": "git"}, "num_findings": 0}
ONE = COMPLETE | {"num_findings": 1}
SHAPES = ["json", "jsonl"]
FORMATS = ["auto", "betterleaks"]


def match():
    return {
        "full": CANARY,
        "value": CANARY,
        "fingerprint": DIGEST,
        "captures": {"secret": CANARY},
        "context": CANARY,
    }


def finding(**changes):
    entry = {
        "rule_id": "github-pat",
        "rule_hash": "0" * 64,
        "description": "GitHub personal access token",
        "confidence": "high",
        "match": match(),
        "attributes": {
            "resource": CANARY,
            "git.sha": COMMIT,
            "git.author_name": CANARY,
            "git.author_email": CANARY,
            "git.message": CANARY,
        },
        "location": {
            "path": "src/auth.py",
            "start_line": 3,
            "end_line": 3,
            "start_column": 9,
            "end_column": 49,
        },
        "component_sets": [
            {"components": [{"rule_id": "part", "match": match(), "location": {"path": CANARY}}]}
        ],
        "tags": [CANARY],
    }
    return entry | changes


def analysis(status):
    return {
        "status": status,
        "status_reason": CANARY,
        "status_metadata": {"token": CANARY},
        "identity": {"email": CANARY, "account": {"name": CANARY}},
        "metadata": {"notes": [CANARY]},
    }


def record(**content):
    # The Go encoder leaves non-ASCII text unescaped.
    return json.dumps({"schema_version": "1"} | content, ensure_ascii=False)


def write_report(tmp_path, shape, findings):
    scan = {
        "state": "complete",
        "source": {"type": "git", "targets": [CANARY]},
        "betterleaks_version": "v2.0.3",
        "num_findings": len(findings),
    }
    if shape == "json":
        envelope = {"schema_version": "1", "findings": findings, "scan": scan}
        text = json.dumps(envelope, indent=1, ensure_ascii=False)
    else:
        text = "\n".join([*(record(finding=item) for item in findings), record(scan=scan)])
    path = tmp_path / f"report.{shape}"
    path.write_text(text + "\n", encoding="utf-8", newline="\n")
    return path


@pytest.mark.parametrize("report_format", FORMATS)
@pytest.mark.parametrize("shape", SHAPES)
def test_a_completed_scan_is_read_in_both_shapes(tmp_path, monkeypatch, shape, report_format):
    def forbidden(*args, **kwargs):
        pytest.fail("reading a report must not contact providers or run a scanner")

    monkeypatch.setattr("socket.create_connection", forbidden)
    monkeypatch.setattr("subprocess.run", forbidden)
    path = write_report(tmp_path, shape, [finding(), finding(rule_id="aws-access-token")])

    findings = load_report(path, report_format=report_format).findings

    assert [item.secret_type for item in findings] == ["github-pat", "aws-access-key"]
    first = findings[0]
    assert (first.scanner, first.rule, first.mapping) == (
        "betterleaks",
        "betterleaks:github-pat",
        "catalog",
    )
    assert (first.path, first.line, first.column, first.commit) == ("src/auth.py", 3, 9, COMMIT)
    assert (first.verified, first.severity) == (None, "high")


def test_findings_in_one_record_and_the_scan_in_the_next_are_read():
    """1.1.0 reads this shape, and the scan record still accounts for every finding."""
    text = record(findings=[finding()]) + "\n" + record(scan=ONE)
    Path("report.jsonl").write_text(text, encoding="utf-8")

    assert len(load_report(Path("report.jsonl")).findings) == 1


@pytest.mark.parametrize("kind", ["filesystem", "git"])
def test_folder_and_git_scans_are_read(kind):
    text = record(findings=[finding()], scan=ONE | {"source": {"type": kind}})
    Path("report.json").write_text(text, encoding="utf-8")

    assert len(load_report(Path("report.json")).findings) == 1


GROWN = ONE | {"source": {"type": "git", "metadata": {"git.commits_scanned": 12}}}


@pytest.mark.parametrize(
    "text",
    [
        record(findings=[finding(added=CANARY)], scan=GROWN, added=CANARY),
        record(finding=finding(added=CANARY), added=CANARY) + "\n" + record(scan=GROWN),
    ],
    ids=SHAPES,
)
def test_fields_added_to_schema_version_1_are_ignored(text):
    """Betterleaks adds fields without a new version, such as `source.metadata` after 2.0.3."""
    Path("report.json").write_text(text, encoding="utf-8")

    assert len(load_report(Path("report.json")).findings) == 1


@pytest.mark.parametrize("report_format", FORMATS)
@pytest.mark.parametrize("shape", SHAPES)
def test_a_completed_scan_without_findings_passes_the_gate(tmp_path, shape, report_format):
    path = write_report(tmp_path, shape, [])

    result = runner.invoke(
        app, ["scan", "check", "--input", str(path), "--format", report_format, "--fail-on", "low"]
    )

    assert result.exit_code == 0, result.output


@pytest.mark.parametrize(
    ("status", "verified", "severity"),
    [
        ("valid", True, "critical"),
        ("invalid", False, "high"),
        ("revoked", False, "high"),
        ("unknown", None, "high"),
        ("error", None, "high"),
        ("needs_validation", None, "high"),
    ],
)
def test_validation_status_means_what_it_means_in_1x(tmp_path, status, verified, severity):
    path = write_report(tmp_path, "json", [finding(analysis=analysis(status))])

    [imported] = load_report(path).findings

    assert imported.verified is verified
    assert imported.severity == severity


@pytest.mark.parametrize("shape", SHAPES)
def test_no_output_carries_the_secret_its_digest_or_personal_data(tmp_path, shape):
    path = write_report(tmp_path, shape, [finding(analysis=analysis("valid"))])
    source = path.read_text(encoding="utf-8")
    assert CANARY in source and DIGEST in source
    outputs = {
        "--json": tmp_path / "canonical.json",
        "--sarif": tmp_path / "report.sarif",
        "--markdown": tmp_path / "report.md",
        "--pr-comment": tmp_path / "comment.md",
        "--remediation": tmp_path / "remediation.json",
        "--opa-input": tmp_path / "opa.json",
        "--defectdojo": tmp_path / "defectdojo.json",
    }
    arguments = ["scan", "check", "--input", str(path), "--repository", "synthetic/betterleaks-v2"]
    for flag, output in outputs.items():
        arguments += [flag, str(output)]

    check = runner.invoke(app, arguments)
    normalize = runner.invoke(app, ["scan", "normalize", "--input", str(path)])
    report = runner.invoke(app, ["report", "--input", str(path)])

    assert (check.exit_code, normalize.exit_code, report.exit_code) == (1, 0, 0), check.output
    written = [output.read_text(encoding="utf-8") for output in outputs.values()]
    for text in (check.output, normalize.output, report.output, *written):
        assert "src/auth.py" in text.replace("\\", "")
        assert CANARY not in text
        assert DIGEST not in text


def test_the_captured_corpus_matches_its_provenance():
    manifest = json.loads((CAPTURED_2X / "provenance.json").read_text(encoding="utf-8"))
    script = CAPTURED_2X.parents[2] / "scripts/capture_betterleaks_v2_fixtures.py"
    assert manifest["version"] == "2.0.3"
    assert manifest["script_sha256"] == hashlib.sha256(script.read_bytes()).hexdigest()
    names = {path.name for path in CAPTURED_2X.iterdir()}
    assert names == {"provenance.json", *manifest["cases"]}
    for name, case in manifest["cases"].items():
        content = (CAPTURED_2X / name).read_bytes()
        assert case["fixture_sha256"] == hashlib.sha256(content).hexdigest()
        assert case["validation_enabled"] is False
        assert not {"--validate", "--analyze"} & set(case["argv"])
        report = json.loads(content.splitlines()[-1] if name.endswith(".jsonl") else content)
        assert case["state"] == report["scan"]["state"]
        assert case["finding_count"] == report["scan"]["num_findings"]
        assert b"\r" not in content


@pytest.mark.parametrize("report_format", FORMATS)
@pytest.mark.parametrize("name", ["file.json", "folder.json"])
def test_a_scanner_upgrade_keeps_the_ids_of_captured_findings(name, report_format):
    """SARIF results and tracker records follow these ids.

    Both producers scanned the same file. `fs .` writes `./sample.env`; 1.x did not.
    """
    after = load_report(CAPTURED_2X / name, report_format=report_format)

    assert after == load_report(CAPTURED_1X, report_format="betterleaks")
    assert len(after.findings) == 2


@pytest.mark.parametrize("report_format", FORMATS)
def test_a_captured_history_scan_keeps_the_commit(report_format):
    document = load_report(CAPTURED_2X / "history.jsonl", report_format=report_format)

    commit = "cc1622062f724a22a999f1427b059feef07bf32e"
    assert [(item.commit, item.fingerprint) for item in document.findings] == [
        (commit, f"betterleaks:{commit}:sample.env:aws-access-token:2"),
        (commit, f"betterleaks:{commit}:sample.env:github-pat:4"),
    ]
    assert CANARY not in document.model_dump_json()


@pytest.mark.parametrize("report_format", FORMATS)
@pytest.mark.parametrize(
    ("name", "exit_code", "reason"),
    [
        ("clean.json", 0, "PASS"),
        ("clean.jsonl", 0, "PASS"),
        # Neither the failed nor the clean scans hold a finding.
        ("failed.json", 2, "did not complete"),
        # The host name `mongo` was masked in the rule and in the file name too.
        ("masked.json", 2, "its rule, path or commit looks masked by --redact"),
    ],
)
def test_a_captured_report_passes_only_when_it_is_whole(name, exit_code, reason, report_format):
    result = runner.invoke(
        app,
        ["scan", "check", "--input", str(CAPTURED_2X / name), "--format", report_format],
    )

    assert result.exit_code == exit_code, result.output
    assert reason in result.output


@pytest.mark.parametrize("file", ["src/auth.py", ".env", ".github/workflows/ci.yml"])
@pytest.mark.parametrize("line", [3, 0])
def test_commit_and_unknown_line_keep_the_1x_fingerprint(tmp_path, line, file):
    """1.x wrote `commit:path:rule:line`, with 0 for a line it did not know; 2.x omits zeros."""
    before = tmp_path / "v1.json"
    entry = {
        "RuleID": "github-pat",
        "Description": "GitHub personal access token",
        "File": file,
        "StartLine": line,
        "Commit": COMMIT,
        "Fingerprint": f"{COMMIT}:{file}:github-pat:{line}",
    }
    before.write_text(json.dumps([entry]), encoding="utf-8")
    location = {"path": file} | ({"start_line": line} if line else {})

    after = load_report(write_report(tmp_path, "jsonl", [finding(location=location)]))

    assert after == load_report(before, report_format="betterleaks")


@pytest.mark.parametrize(
    "changes",
    [
        {"attributes": {"git.sha": CANARY}},
        {"location": {"path": "src/auth.py", "start_line": CANARY}},
    ],
)
def test_text_in_place_of_a_commit_or_line_is_not_copied(tmp_path, changes):
    [imported] = load_report(write_report(tmp_path, "json", [finding(**changes)])).findings

    assert CANARY not in imported.model_dump_json()


@pytest.mark.parametrize(
    "changes",
    [
        {"location": {"path": "app/[...slug]/page.tsx"}},
        {"location": {"path": "[[...slug]]/page.tsx"}},
        {"location": {"path": "server/[...].ts"}},
        {"location": {"path": "app/feed/(...)photo/page.tsx"}},
        {"location": {"path": "docs/redacted.env"}},
        {"attributes": {"git.sha": COMMIT, "git.REDACTED_name": CANARY}},
        {"description": "A credential for REDACTED"},
    ],
)
def test_only_a_masked_rule_path_or_commit_stops_the_report(tmp_path, changes):
    """Route files of web frameworks have three dots of their own."""
    report = write_report(tmp_path, "json", [finding(**changes)])

    assert len(load_report(report).findings) == 1


@pytest.mark.parametrize(
    "path",
    [
        "src/(...)/db.env",
        "src/(...-area)/db.env",
        "app/[...]/db.env",
        "app/[[...]]/db.env",
        "config/db(...).env",
        "config/db[...].env",
        "app/[...REDACTED]/route.ts",
        "app/[[...REDACTED]]/page.tsx",
        "app/[...next...]/route.ts",
        "app/[......]/route.ts",
    ],
)
def test_a_masked_name_in_brackets_is_not_taken_for_a_route(tmp_path, path):
    """`--redact=95` turns both `(admin)` and `(app)` into `(...)`, so two files look like one.

    A route name can hold a masked value too: `[...nextauth]` when a user is called `nextauth`.
    """
    report = write_report(tmp_path, "json", [finding(location={"path": path})])

    with pytest.raises(FindingParseError, match=MASKED):
        load_report(report)


def test_a_next_line_character_in_a_value_does_not_split_a_record(tmp_path):
    author = {"git.sha": COMMIT, "git.author_name": "Synthetic\x85Author"}
    path = write_report(tmp_path, "jsonl", [finding(attributes=author)])
    assert "\x85" in path.read_text(encoding="utf-8")

    for report_format in FORMATS:
        assert len(load_report(path, report_format=report_format).findings) == 1


def test_a_document_that_names_another_schema_keeps_it():
    """Detection of 2.x comes last, so no report that was already accepted changes identity."""
    clean_2x = {"schema_version": "1", "findings": [], "scan": COMPLETE}
    assert detect_format(json.dumps(clean_2x), source="report.json") == "betterleaks"
    for known, expected in (
        ({"schema": "secguard.findings/v1"}, "canonical"),
        ({"schema": "secguard.synthetic-findings/v1"}, "synthetic"),
        ({"results": {}, "version": "1.5.0"}, "detect-secrets"),
    ):
        assert detect_format(json.dumps(clean_2x | known), source="report.json") == expected


MASKED = "masked by --redact; scan again with --silent and without --redact"
# `betterleaks validate --jsonl` writes this: the same schema version, without a location.
LIVE_CREDENTIAL = record(rule_id="github-pat", analysis=analysis("valid"))
UNUSABLE = {
    "no scan record": (record(findings=[]), "no scan record"),
    "scan is not an object": (record(findings=[], scan=[CANARY]), "no scan record"),
    "interrupted before any finding": (
        record(findings=[], scan=COMPLETE | {"state": "incomplete"}),
        "did not complete",
    ),
    "interrupted after a finding": (
        record(findings=[finding()], scan=ONE | {"state": "incomplete"}),
        "did not complete",
    ),
    "unknown state": (record(findings=[], scan=COMPLETE | {"state": CANARY}), "did not complete"),
    "no state": (record(findings=[], scan={"num_findings": 0}), "did not complete"),
    "finding removed": (record(findings=[], scan=ONE), "different number of findings"),
    "finding added": (record(findings=[finding()], scan=COMPLETE), "different number of findings"),
    "no count": (
        record(findings=[], scan=COMPLETE | {"num_findings": None}),
        "different number of findings",
    ),
    "true as the count": (
        record(findings=[finding()], scan=ONE | {"num_findings": True}),
        "different number of findings",
    ),
    **{
        f"{kind} scan": (
            record(findings=[], scan=COMPLETE | {"source": {"type": kind}}),
            "only filesystem and git scans",
        )
        # A patch on standard input that Betterleaks does not recognize ends as a clean scan.
        for kind in ("stdin", "container", "github", "gitlab", "huggingface", "s3", "url", CANARY)
    },
    "scan of unknown origin": (
        record(findings=[], scan=COMPLETE | {"source": CANARY}),
        "only filesystem and git scans",
    ),
    "masked rule": (record(findings=[finding(rule_id="REDACTEDdb-uri")], scan=ONE), MASKED),
    "partly masked rule": (record(findings=[finding(rule_id="mo...db-uri")], scan=ONE), MASKED),
    "masked path": (
        record(findings=[finding(location={"path": "config/REDACTED.env"})], scan=ONE),
        MASKED,
    ),
    "partly masked path": (
        record(findings=[finding(location={"path": "config/mo....env"})], scan=ONE),
        MASKED,
    ),
    "masked commit": (
        record(findings=[finding(attributes={"git.sha": f"REDACTED{COMMIT[4:]}"})], scan=ONE),
        MASKED,
    ),
    "masked commit attribute": (
        record(findings=[finding(attributes={"REDACTED.sha": COMMIT})], scan=ONE),
        MASKED,
    ),
    "masked end of the commit attribute": (
        record(findings=[finding(attributes={"git.REDACTED": COMMIT})], scan=ONE),
        MASKED,
    ),
    "later schema": (record(schema_version="2", findings=[], scan=COMPLETE), "schema_version"),
    "numeric schema": (record(schema_version=1, findings=[], scan=COMPLETE), "schema_version"),
    "no schema": (json.dumps({"findings": [], "scan": COMPLETE}), "schema_version"),
    "findings is not an array": (
        record(findings={"0": finding()}, scan=ONE),
        "findings must be a JSON array",
    ),
    "finding is not an object": (record(findings=[CANARY], scan=ONE), "must be a JSON object"),
    "location is not an object": (
        record(findings=[finding(location=CANARY)], scan=ONE),
        "location must be a JSON object",
    ),
    "analysis is not an object": (
        record(findings=[finding(analysis="valid")], scan=ONE),
        "analysis must be a JSON object",
    ),
    "attributes is not an object": (
        record(findings=[finding(attributes=[CANARY])], scan=ONE),
        "attributes must be a JSON object",
    ),
    "null status": (
        record(findings=[finding(analysis=analysis(None))], scan=ONE),
        "unsupported validation status",
    ),
    "unknown status": (
        record(findings=[finding(analysis=analysis(CANARY))], scan=ONE),
        "unsupported validation status",
    ),
    "no rule": (record(findings=[finding(rule_id=None)], scan=ONE), "missing RuleID"),
    "no path": (record(findings=[finding(location={})], scan=ONE), "missing a file path"),
    "absolute path": (
        record(findings=[finding(location={"path": "/srv/app/auth.py"})], scan=ONE),
        "unusable file path",
    ),
    "path outside the repository": (
        record(findings=[finding(location={"path": "../outside.env"})], scan=ONE),
        "unusable file path",
    ),
    "path that climbs a folder": (
        record(findings=[finding(location={"path": "./src/../auth.py"})], scan=ONE),
        "unusable file path",
    ),
    "lines without a scan record": (record(finding=finding()), "no scan record"),
    "not an object": ("null", "schema_version"),
    "line that is not an object": (
        "\n".join([record(finding=finding()), "[]", record(scan=ONE)]),
        "schema_version",
    ),
    "line with a later schema": (
        "\n".join([record(finding=finding()), record(schema_version="2", scan=ONE)]),
        "schema_version",
    ),
    "live credential before a clean scan": (
        LIVE_CREDENTIAL + "\n" + record(scan=COMPLETE),
        "neither a finding nor the scan",
    ),
    "live credential after a finding": (
        "\n".join([record(finding=finding()), LIVE_CREDENTIAL, record(scan=ONE)]),
        "neither a finding nor the scan",
    ),
    "live credential with an empty scan": (
        record(rule_id="github-pat", scan=None) + "\n" + record(scan=COMPLETE),
        "neither a finding nor the scan",
    ),
    "live credential with no findings": (
        record(rule_id="github-pat", findings=[]) + "\n" + record(scan=COMPLETE),
        "neither a finding nor the scan",
    ),
    "array of 2.x findings from the Go SDK": (json.dumps([finding()]), "missing a file path"),
    "line after the scan record": (
        record(scan=COMPLETE) + "\n" + record(finding=finding()),
        "after the final scan record",
    ),
    "interrupted report joined to a clean one": (
        record(scan=COMPLETE | {"state": "incomplete"}) + "\n" + record(scan=COMPLETE),
        "after the final scan record",
    ),
    "clean report joined to one with a finding": (
        "\n".join(
            json.dumps(json.loads(text), indent=1)
            for text in (
                record(findings=[], scan=COMPLETE),
                record(findings=[finding()], scan=ONE),
            )
        ),
        "Extra data",
    ),
    "cut inside a line": (
        record(finding=finding()) + "\n" + record(finding=finding())[:-30],
        "record 2: line 1",
    ),
    "killed before the first finding": (
        '{\n "schema_version": "1",\n "findings": [',
        "report.json: line 3",
    ),
    "cut inside the envelope": (
        '{\n "schema_version": "1",\n "findings": [\n  {"rule_id": "github-pat",\n',
        "report.json: line 5",
    ),
}


def deepest_readable_object():
    """Return how deeply JSON objects may nest before this interpreter refuses to read them."""
    low, high = 1, 500_000
    while low < high:
        middle = (low + high + 1) // 2
        try:
            json.loads('{"a":' * middle + "0" + "}" * middle)
            low = middle
        except RecursionError:
            high = middle - 1
    return low


@pytest.mark.parametrize("field", ["rule_id", "path"])
def test_a_value_too_deep_to_print_is_an_input_error(tmp_path, field):
    """Python 3.14 reads objects nested more deeply than it can print."""
    limit = deepest_readable_object()
    for percent in (50, 95, 97, 99):
        depth = limit * percent // 100
        changes = {"rule_id": CANARY} if field == "rule_id" else {"location": {"path": CANARY}}
        text = record(
            findings=[finding(attributes={}, match={}, component_sets=[], tags=[], **changes)],
            scan=ONE,
        )
        path = tmp_path / "report.json"
        path.write_text(
            text.replace(json.dumps(CANARY), '{"a":' * depth + "0" + "}" * depth), encoding="utf-8"
        )

        with pytest.raises(FindingParseError):
            load_report(path)


def test_an_empty_file_is_refused_when_betterleaks_is_named(tmp_path):
    """A JSON Lines scan killed before its first finding leaves one; auto reads it as TruffleHog."""
    path = tmp_path / "report.jsonl"
    path.touch()

    named = runner.invoke(app, ["scan", "check", "--input", str(path), "--format", "betterleaks"])
    detected = runner.invoke(app, ["scan", "check", "--input", str(path)])

    assert named.exit_code == 2
    assert detected.exit_code == 0
    assert "empty" in detected.output


@pytest.mark.parametrize("report_format", FORMATS)
@pytest.mark.parametrize(("text", "reason"), UNUSABLE.values(), ids=UNUSABLE.keys())
def test_an_unusable_report_never_becomes_a_gate_decision(text, reason, report_format):
    Path("report.json").write_text(text, encoding="utf-8", newline="\n")

    result = runner.invoke(
        app,
        [
            "scan",
            "check",
            "--input",
            "report.json",
            "--format",
            report_format,
            "--json",
            "out.json",
        ],
    )

    assert result.exit_code == 2, result.output
    assert not Path("out.json").exists()
    assert CANARY not in result.output
    assert DIGEST not in result.output
    # Detection may refuse a report before the adapter can explain why.
    if report_format == "betterleaks":
        assert reason in result.output
