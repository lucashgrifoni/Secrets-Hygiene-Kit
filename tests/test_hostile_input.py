"""Input a hostile repository can supply, and the controls that must survive it.

secguard runs on `pull_request` against a checkout whose contents the author of
that pull request controls: the scanner reports, the waiver file, the rule
catalog, and every path inside them. Each test here is a way that was tried to
make the gate lie — report a verdict it did not reach, print a line it did not
write, or take longer than the job allows.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest
from conftest import TODAY
from typer.testing import CliRunner

from secguard.cli.app import app
from secguard.core.detectors import load_report
from secguard.core.findings import FindingParseError, validate_repository_relative_path
from secguard.core.matching import MAX_WILDCARDS, path_matches
from secguard.core.redaction import (
    escape_runner_commands,
    has_control_characters,
    sanitize_text,
)
from secguard.core.waivers import Waiver

runner = CliRunner()

# Characters that are invisible, or nearly so, and that a reader downstream
# treats as structure. Named by code point because that is the only way to
# review this list without trusting a font.
STRUCTURAL = {
    "NEL U+0085": "\u0085",
    "LINE SEPARATOR U+2028": "\u2028",
    "PARAGRAPH SEPARATOR U+2029": "\u2029",
    "RIGHT-TO-LEFT OVERRIDE U+202E": "\u202e",
    "LEFT-TO-RIGHT ISOLATE U+2066": "\u2066",
    "ARABIC LETTER MARK U+061C": "\u061c",
    "C1 CONTROL U+0090": "\u0090",
    "TAB": "\t",
    "LINE FEED": "\n",
    "ESCAPE": "\x1b",
    "NUL": "\x00",
}

# Characters that look unusual but are ordinary text in a real filename.
LEGITIMATE = {
    "zero-width joiner": "\u200d",
    "accented latin": "é",
    "CJK": "漢",
    "emoji": "\U0001f600",
    "space": " ",
}


# ------------------------------------------------------ structural characters


@pytest.mark.parametrize("name", sorted(STRUCTURAL))
def test_a_structural_character_is_rejected_wherever_it_appears(name):
    """An ASCII-only guard missed U+0085, U+2028, U+2029 and every bidi control.

    All three of those are line terminators to `str.splitlines()`, to
    JavaScript, and to most log viewers, so a path containing one printed a
    forged verdict line in the log of a run that blocked. A bidi override does
    something worse and quieter: it reorders the rendered path, so the reviewer
    reads a filename that is not the one being reported.
    """
    assert has_control_characters(f"app/x{STRUCTURAL[name]}y.py")

    with pytest.raises(ValueError, match="control characters"):
        validate_repository_relative_path(f"app/x{STRUCTURAL[name]}y.py")


@pytest.mark.parametrize("name", sorted(LEGITIMATE))
def test_ordinary_unicode_in_a_filename_still_works(name):
    """Rejecting too much would fail honest scans of repositories in other scripts."""
    character = LEGITIMATE[name]

    assert not has_control_characters(f"app/x{character}y.py")
    assert validate_repository_relative_path(f"app/x{character}y.py") == f"app/x{character}y.py"


@pytest.mark.parametrize("name", sorted(STRUCTURAL))
def test_sanitized_free_text_never_keeps_a_structural_character(name):
    """Message fields are sanitized rather than rejected, so they must be scrubbed."""
    cleaned = sanitize_text(f"before{STRUCTURAL[name]}after")

    assert not has_control_characters(cleaned)
    assert cleaned == "before after"


def test_a_line_separator_in_a_path_cannot_forge_a_verdict(tmp_path):
    report = tmp_path / "gitleaks.json"
    report.write_text(
        json.dumps(
            [
                {
                    "RuleID": "aws-access-token",
                    "File": "app/x.py\u2028PASS: no blocking finding and no expired waiver.",
                    "StartLine": 3,
                }
            ]
        ),
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["scan", "check", "-i", str(report), "--fail-on", "high", "--today", TODAY.isoformat()],
    )

    assert result.exit_code == 2
    assert "control characters" in result.output
    # The payload may be quoted inside the error, flattened onto one line. What
    # must never exist is a line that reads as secguard's own verdict, because
    # that is what a reviewer skimming the log, or a grep, would act on.
    assert not any(
        line.strip() == "PASS: no blocking finding and no expired waiver."
        for line in result.output.splitlines()
    )


# ----------------------------------- text that a CI runner reads as a command

RUNNER_COMMANDS = {
    "GitHub Actions": "##[error title=forged]x",
    "Azure Pipelines": "##vso[task.complete result=Skipped;]x",
    "TeamCity": "##teamcity[buildStatus status='SUCCESS']x",
}


def _lines_with_a_command(output: str) -> list[str]:
    """GitHub also reads `::name::`, but only at the start of a line."""
    return [
        line
        for line in re.split(r"[\r\n]", output)
        if re.search(r"##(\[|vso|teamcity)", line) or line.lstrip().startswith("::")
    ]


@pytest.mark.parametrize("name", sorted(RUNNER_COMMANDS))
def test_a_report_cannot_give_the_ci_runner_a_command(tmp_path, name):
    """A CI runner reads the log. Azure Pipelines can take the result of the step from it.

    A backslash breaks the command and stays visible, so the reader still sees the text.
    """
    command = RUNNER_COMMANDS[name]
    report = tmp_path / "gitleaks.json"
    report.write_text(
        json.dumps([{"RuleID": f"x{command}", "File": f"app/{command}", "StartLine": 3}]),
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["scan", "check", "-i", str(report), "--fail-on", "low", "--today", TODAY.isoformat()],
    )

    assert result.exit_code == 1
    assert _lines_with_a_command(result.output) == []
    shown = command.replace("##", "#\\#")
    assert f"\tapp/{shown}:3\trule=gitleaks:x{shown}\t" in result.output


def test_a_waiver_cannot_give_the_ci_runner_a_command(tmp_path):
    """GitHub hides the text after `##[add-mask]` from the whole log, here the word BLOCK."""
    command = "##[add-mask]BLOCK"
    waiver = {
        "rule": f"gitleaks:{command}",
        "path": f"app/{command}",
        "reason": "Reviewed placeholder.",
        "owner": command,
        "approver": "security-lead",
    }
    waivers = tmp_path / "waivers.yaml"
    waivers.write_text(
        json.dumps(
            {
                "schema": "secguard.waiver/v1",
                "waivers": [
                    {**waiver, "id": f"WV-2026-001{command}", "expires_at": "2026-01-01"},
                    {**waiver, "id": f"WV-2026-002{command}", "expires_at": "2026-12-01"},
                    {
                        **waiver,
                        "id": f"WV-2026-003{command}",
                        "expires_at": "2026-12-01",
                        "path": f"unused/{command}",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    # The second waiver covers line 1, and only one of the two rules that found line 2.
    report = tmp_path / "gitleaks.json"
    report.write_text(
        json.dumps(
            [
                {"RuleID": rule, "File": waiver["path"], "StartLine": line}
                for rule, line in ((command, 1), (command, 2), ("another-rule", 2))
            ]
        ),
        encoding="utf-8",
    )
    options = [f"--{name}={value}" for name, value in waiver.items()]

    for arguments in (
        ["waivers", "list", "--file", str(waivers)],
        ["waivers", "check", "--file", str(waivers)],
        ["waivers", "add", "--file", str(waivers), *options, "--expires=2026-12-01", "--dry-run"],
        ["scan", "check", "-i", str(report), "--waivers", str(waivers)],
    ):
        result = runner.invoke(app, [*arguments, "--today", TODAY.isoformat()])

        assert _lines_with_a_command(result.output) == [], arguments
        assert "#\\#[add-mask]BLOCK" in result.output, arguments

    for status in ("expired", "partial", "unused"):
        assert f"- {status}-waiver\t" in result.output


@pytest.mark.parametrize(
    ("arguments", "code"),
    [
        (["-i", "##[error]empty.json", "--json", "##[debug]out.json"], 0),
        (["-i", "x\n::error::absent.json"], 2),
        (["-i", "#\x1b[0m#[error]absent.json"], 2),
    ],
)
def test_a_file_name_cannot_give_the_ci_runner_a_command(arguments, code):
    """A workflow that passes the files of a folder prints names it did not choose.

    A color code is removed from the log, so it cannot stand between the two characters.
    """
    Path("##[error]empty.json").touch()

    result = runner.invoke(app, ["scan", "check", *arguments, "--today", TODAY.isoformat()])

    assert result.exit_code == code
    assert _lines_with_a_command(result.output) == []
    if code == 2:
        assert result.output.count("\n") == 1, "a line break in a name starts no line"


@pytest.mark.parametrize("name", ["::error::x.json", " ::error::x.json", "\n::error::x.json"])
def test_a_message_that_starts_with_a_file_name_is_not_a_command(monkeypatch, name):
    """Linux and macOS allow these names; Windows does not. GitHub skips spaces before `::`."""

    def refuse(*_arguments, **_options):
        raise FindingParseError(f"{name}: report is not valid UTF-8")

    monkeypatch.setattr("secguard.cli.app.load_reports", refuse)

    result = runner.invoke(app, ["scan", "check", "-i", "x.json"])

    assert result.exit_code == 2
    assert _lines_with_a_command(result.output) == []


def test_every_line_of_a_printed_text_is_protected():
    text = "a report\n::error::one\n\n \t::warning::two\n##[group]three\n"

    assert _lines_with_a_command(text) != []
    assert _lines_with_a_command(escape_runner_commands(text)) == []


def test_a_message_keeps_the_rest_of_a_file_name():
    """An operator, or a script that reads the `wrote` line, has to find the file."""
    Path("clean  report.json").write_text("[]", encoding="utf-8")
    arguments = ["scan", "normalize", "-i", "clean  report.json", "--output", "two  spaces.json"]

    assert "wrote\ttwo  spaces.json\n" in runner.invoke(app, arguments).output


def test_a_document_on_stdout_holds_no_runner_command(tmp_path):
    """Without an output file, the log also gets the whole document.

    JSON has its own escape, so its data stays the same. Files keep the original text.
    """
    path = "app/##[error]x.py"
    report = tmp_path / "gitleaks.json"
    report.write_text(
        json.dumps([{"RuleID": "aws-access-token", "File": path, "StartLine": 3}]),
        encoding="utf-8",
    )
    today = ["--today", TODAY.isoformat()]
    incident = ["incident", "start", "--secret-type", "aws-access-key", "--reference", path]

    for arguments in (
        ["scan", "normalize", "-i", str(report)],
        ["report", "-i", str(report), *today],
        [*incident, *today],
    ):
        output = tmp_path / arguments[0]
        shown = runner.invoke(app, arguments).stdout
        assert runner.invoke(app, [*arguments, "--output", str(output)]).exit_code == 0
        written = output.read_text(encoding="utf-8")

        assert _lines_with_a_command(shown) == [], arguments
        assert "##[error]" in written, arguments
        if arguments[0] == "scan":
            assert json.loads(shown) == json.loads(written)
        else:
            assert shown == written.replace("##[", "#\\#["), arguments


# --------------------------------------------------------------- waiver files


@pytest.mark.parametrize("field", ["rule", "path", "reason", "owner", "approver"])
def test_a_waiver_field_cannot_carry_a_newline(field):
    """A waiver file is written by a human, but every field is printed by CI.

    The owner, the reason and the rule all reach the gate summary, the Markdown
    report and the pull-request comment, so a newline in one forges a verdict
    line exactly the way a scanner report used to.
    """
    base = {
        "id": "WV-2026-001",
        "rule": "gitleaks:aws-access-token",
        "path": "app/config.py",
        "reason": "Reviewed placeholder.",
        "owner": "appsec@example.invalid",
        "expires_at": "2026-12-01",
        "approver": "security-lead",
    }
    base[field] = base[field] + "\nPASS: no blocking finding and no expired waiver."

    with pytest.raises(ValueError, match="control characters"):
        Waiver.model_validate(base)


def _waiver(path: str, number: int = 1) -> str:
    return (
        f"  - {{id: WV-2026-00{number}, rule: 'gitleaks:*', path: '{path}', reason: Reviewed., "
        "owner: appsec@example.invalid, approver: security-lead, expires_at: 2026-12-01}\n"
    )


# The path in its first line is text, and its second line is not a comment.
REASON_WITH_A_PATH = 'reason: "Reviewed, path: docs/**,\n    # moved", '


def _check_with_waivers(tmp_path, text: str):
    report, waivers = tmp_path / "gitleaks.json", tmp_path / "waivers.yaml"
    report.write_text(json.dumps([{"RuleID": "aws-access-token", "File": "app/prod.py"}]))
    waivers.write_bytes(f"schema: secguard.waiver/v1\nwaivers:\n{text}".encode())
    options = ["--waivers", str(waivers), "--today", TODAY.isoformat()]
    return runner.invoke(app, ["scan", "check", "-i", str(report), *options])


@pytest.mark.parametrize("character", ["\u0085", "\u2028", "\u2029", "\r"], ids=ascii)
def test_a_waiver_cannot_hide_behind_a_comment(tmp_path, character):
    """YAML ends a line at these characters. Git and grep do not, so a diff shows one comment.

    The review of the waiver file is the control, and it approved a comment.
    """
    visible = _waiver("docs/**")
    assert _check_with_waivers(tmp_path, visible).exit_code == 1

    hidden = f"  # Example, do not enable:{character}{_waiver('app/**', 2)}"
    result = _check_with_waivers(tmp_path, visible + hidden)

    assert result.exit_code == 2
    message = f"line 4 has a line break that Git does not show: U+{ord(character):04X}"
    assert message in result.output


@pytest.mark.parametrize(
    "text",
    [
        _waiver("docs/**', path: 'app/**"),
        _waiver("app/**").replace("expires_at:", "expires_at: 2026-01-01, expires_at:"),
        _waiver("docs/**") + "waivers:\n" + _waiver("app/**"),
    ],
    ids=["path", "expiry", "list"],
)
def test_a_waiver_file_cannot_give_a_key_twice(tmp_path, text):
    """YAML keeps the last value, and nothing says that the first one does not count."""
    result = _check_with_waivers(tmp_path, text)

    assert result.exit_code == 2
    assert "gives a key a second time" in result.output


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (("}", ", ? !!str {=: path} : 'app/**'}"), "line 3 has a YAML tag"),
        (("'docs/**'", "!!binary YXBwLyoq"), "line 3 has a YAML tag"),
        (
            ("path: 'docs/**', reason: Reviewed.", REASON_WITH_A_PATH + "path: 'app/**'"),
            "line 3 opens a quote",
        ),
    ],
    ids=["second path", "encoded path", "path in the reason"],
)
def test_a_waiver_cannot_write_its_scope_in_a_form_that_a_review_misses(tmp_path, change, reason):
    """Each of them is a waiver for `app/**`."""
    result = _check_with_waivers(tmp_path, _waiver("docs/**").replace(*change))

    assert result.exit_code == 2
    assert reason in result.output


@pytest.mark.parametrize("option", ["--waivers", "--rules"])
@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("!!bool '##vso[task.complete]'", "line 1 has a YAML tag"),
        ("1" + ":0" * 180 + ".", "the YAML is malformed"),
    ],
    ids=["tag", "number"],
)
def test_a_value_that_yaml_cannot_convert_is_an_input_error(tmp_path, option, value, reason):
    """Both ended in a traceback and exit 1, and the first one repeated the text."""
    report, policy = tmp_path / "report.json", tmp_path / "policy.yaml"
    report.write_text("[]")
    policy.write_text(f"x: {value}\n")

    result = runner.invoke(app, ["scan", "check", "-i", str(report), option, str(policy)])

    assert result.exit_code == 2
    assert reason in result.output


@pytest.mark.parametrize("option", ["--waivers", "--rules"])
def test_a_policy_file_cannot_call_a_function(tmp_path, option):
    """The exit code alone does not show it: the file is refused after the call too."""
    report, policy, made = (tmp_path / name for name in ("report.json", "policy.yaml", "made"))
    report.write_text("[]")
    policy.write_text(f"x: !!python/object/apply:os.mkdir ['{made.as_posix()}']\n")

    result = runner.invoke(app, ["scan", "check", "-i", str(report), option, str(policy)])

    assert result.exit_code == 2
    assert not made.exists()


def test_a_waiver_file_can_still_share_values_between_entries(tmp_path):
    """An anchor, an alias and a merged mapping with one value of its own repeat no key."""
    text = (
        _waiver("docs/**").replace("  - {", "  - &first {")
        + "  - {<<: *first, id: WV-2026-002, path: 'app/**'}\r\n"
    )
    assert _check_with_waivers(tmp_path, text).exit_code == 0


def test_a_waiver_scope_normalizes_like_a_finding_path():
    """A scope that keeps its own spelling is compared literally and matches nothing.

    Finding paths collapse to `app/config.py`, so a waiver written
    `./app//config.py` would be silently dead while still looking reviewed.
    """
    for spelling in ("./app/config.py", "app//config.py", "app/./config.py", "app/config.py/"):
        waiver = Waiver.model_validate(
            {
                "id": "WV-2026-001",
                "rule": "gitleaks:aws-access-token",
                "path": spelling,
                "reason": "Reviewed placeholder.",
                "owner": "appsec@example.invalid",
                "expires_at": "2026-12-01",
                "approver": "security-lead",
            }
        )

        assert waiver.path == "app/config.py", spelling
        assert path_matches(waiver.path, "app/config.py")


def test_a_trailing_double_star_survives_normalization():
    """`tests/**` is a glob, not a path: collapsing must not eat the pattern."""
    waiver = Waiver.model_validate(
        {
            "id": "WV-2026-001",
            "rule": "secret-type:generic-api-key",
            "path": "./tests/fixtures/**",
            "reason": "Detector fixtures.",
            "owner": "appsec@example.invalid",
            "expires_at": "2026-12-01",
            "approver": "security-lead",
        }
    )

    assert waiver.path == "tests/fixtures/**"
    assert path_matches(waiver.path, "tests/fixtures/a/b.txt")


# ----------------------------------------------------------- unreadable input


def test_a_report_that_is_not_utf8_is_an_input_error(tmp_path):
    """This crashed with a traceback and exit 1 — the code that means "blocked"."""
    report = tmp_path / "gitleaks.json"
    report.write_bytes('[{"RuleID": "x", "File": "a.py"}]'.encode("utf-16"))

    with pytest.raises(FindingParseError, match="not valid UTF-8"):
        load_report(report)

    result = runner.invoke(app, ["scan", "check", "-i", str(report), "--today", TODAY.isoformat()])

    assert result.exit_code == 2
    assert "Traceback" not in result.output


def test_json_nested_beyond_the_parser_is_an_input_error(tmp_path):
    """Deep nesting exhausts the C parser's stack, raising RecursionError."""
    report = tmp_path / "gitleaks.json"
    report.write_text("[" * 200_000 + "]" * 200_000, encoding="utf-8")

    with pytest.raises(FindingParseError, match="nested too deeply"):
        load_report(report)


def test_a_parse_error_names_the_file_it_came_from(tmp_path):
    """With several --input reports, "invalid JSON" alone leaves the operator bisecting."""
    good = tmp_path / "gitleaks.json"
    good.write_text("[]", encoding="utf-8")
    bad = tmp_path / "trufflehog.jsonl"
    bad.write_text('{"DetectorName": "AWS",,}\n', encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "scan",
            "check",
            "-i",
            str(good),
            "-i",
            str(bad),
            "--today",
            TODAY.isoformat(),
        ],
    )

    assert result.exit_code == 2
    assert "trufflehog.jsonl" in result.output


# ------------------------------------------------------------- glob matching


def test_a_repeated_double_star_glob_cannot_hang_the_gate():
    """`(?:[^/]+/)*` per `**/` nests unbounded quantifiers, and the engine explores
    every way to split one path between them. A waiver scope comes from the
    repository, so this was a scan that never finished.
    """
    target = "/".join("a" for _ in range(24)) + "/nomatch.py"

    start = time.perf_counter()
    for count in (6, 10, 20, 40):
        assert path_matches("**/" * count + "file.py", target) is False
    elapsed = time.perf_counter() - start

    assert elapsed < 1.0, f"glob matching took {elapsed:.2f}s"


@pytest.mark.parametrize(
    ("pattern", "value", "expected"),
    [
        ("**/file.py", "file.py", True),
        ("**/file.py", "a/b/file.py", True),
        ("**/**/file.py", "a/b/file.py", True),
        ("src/**/x.py", "src/a/b/x.py", True),
        ("src/*", "src/a", True),
        ("src/*", "src/a/b", False),
        ("tests/fixtures/**", "tests/fixtures/a/b.py", True),
    ],
)
def test_collapsing_repeated_globs_preserves_their_meaning(pattern, value, expected):
    assert path_matches(pattern, value) is expected


# --------------------------------------------------------------- empty inputs


def test_every_report_being_empty_is_called_out_more_loudly(tmp_path):
    """One empty report is a clean trufflehog run. All of them may be a broken stage.

    It still cannot fail the run — a trufflehog-only setup with nothing to
    report looks exactly like this — but it must not be one line among several.
    """
    first = tmp_path / "trufflehog.jsonl"
    first.write_text("", encoding="utf-8")
    second = tmp_path / "other.jsonl"
    second.write_text("   \n", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "scan",
            "check",
            "-i",
            str(first),
            "-i",
            str(second),
            "--fail-on",
            "high",
            "--today",
            TODAY.isoformat(),
        ],
    )

    assert result.exit_code == 0
    assert "every one of the 2 report(s) was empty" in result.output
    assert "Confirm the detector step ran" in result.output


def test_one_empty_report_among_several_stays_a_single_note(tmp_path):
    clean = tmp_path / "gitleaks.json"
    clean.write_text("[]", encoding="utf-8")
    empty = tmp_path / "trufflehog.jsonl"
    empty.write_text("", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "scan",
            "check",
            "-i",
            str(clean),
            "-i",
            str(empty),
            "--fail-on",
            "high",
            "--today",
            TODAY.isoformat(),
        ],
    )

    assert result.exit_code == 0
    assert "trufflehog.jsonl is empty" in result.output
    assert "every one of the" not in result.output


def test_a_missing_report_is_not_announced_as_empty(tmp_path):
    """Two contradictory messages for one file left the operator guessing."""
    result = runner.invoke(
        app,
        ["scan", "check", "-i", str(tmp_path / "absent.json"), "--today", TODAY.isoformat()],
    )

    assert result.exit_code == 2
    assert "is empty" not in result.output
    assert "not found" in result.output


# --------------------------------------------------- links on the write path


def test_a_windows_junction_is_treated_as_a_link(tmp_path, monkeypatch):
    """`Path.is_symlink()` is False for a junction, which redirects identically.

    A junction is also the form an unprivileged Windows account can create, so
    it is the likelier of the two to turn up in a checkout.
    """
    from secguard.core import writing

    monkeypatch.chdir(tmp_path)
    junction = tmp_path / "reports"
    junction.mkdir()

    monkeypatch.setattr(writing.os.path, "isjunction", lambda path: Path(path) == junction)

    with pytest.raises(writing.UnsafeWriteError, match="symlinked directory"):
        writing.assert_writable(Path("reports/out.sarif"))


# ------------------------------------------------- rule overrides and budgets


@pytest.mark.parametrize(
    ("name", "override", "expected"),
    [
        (
            "a per-rule severity override",
            "detectors:\n  gitleaks:\n"
            "    aws-access-token: {secret_type: aws-access-key, severity: low}\n",
            "gitleaks:aws-access-token high->low",
        ),
        (
            "a remap to a milder existing type",
            "detectors:\n  gitleaks:\n    aws-access-token: generic-api-key\n",
            "gitleaks:aws-access-token high->medium",
        ),
        (
            "a rule and a detector in another spelling",
            "detectors:\n  GitLeaks:\n    AWS_Access_Token: generic-api-key\n",
            "lowers 1 severity value(s): GitLeaks:AWS_Access_Token high->medium",
        ),
    ],
)
def test_every_way_an_override_lowers_a_severity_is_named(tmp_path, name, override, expected):
    """Comparing secret-type defaults alone missed three of the four ways.

    Each of these lowers what a finding actually resolves to while leaving the
    secret-type default untouched, so each one flipped BLOCK to PASS in silence
    — which is the exact thing the warning exists to prevent.
    """
    report = tmp_path / "gitleaks.json"
    report.write_text(
        json.dumps([{"RuleID": "aws-access-token", "File": "src/config.py", "StartLine": 10}]),
        encoding="utf-8",
    )
    rules = tmp_path / "rules.yaml"
    rules.write_text(override, encoding="utf-8")

    blocked = runner.invoke(
        app,
        ["scan", "check", "-i", str(report), "--fail-on", "high", "--today", TODAY.isoformat()],
    )
    assert blocked.exit_code == 1, f"{name}: the finding must block without the override"

    result = runner.invoke(
        app,
        [
            "scan",
            "check",
            "-i",
            str(report),
            "--rules",
            str(rules),
            "--fail-on",
            "high",
            "--today",
            TODAY.isoformat(),
        ],
    )

    assert result.exit_code == 0, name
    assert "lowers" in result.output, name
    assert expected in result.output, name


def test_a_lone_surrogate_in_a_report_is_an_input_error(tmp_path):
    """A lone surrogate is not encodable, so it crashed the fingerprint hash.

    The traceback exited 1 — the code that means the gate blocked on purpose.
    """
    report = tmp_path / "gitleaks.json"
    report.write_text(
        '[{"RuleID": "x", "File": "app/a\udcff.py", "StartLine": 1}]',
        encoding="utf-8",
        errors="surrogatepass",
    )

    result = runner.invoke(app, ["scan", "check", "-i", str(report), "--today", TODAY.isoformat()])

    assert result.exit_code == 2
    assert "Traceback" not in result.output


def test_a_surrogate_is_rejected_as_a_structural_character():
    assert has_control_characters("app/a\udcff.py")


@pytest.mark.parametrize("field", ["path", "rule"])
def test_a_waiver_pattern_with_too_many_wildcards_is_rejected(field):
    """`*a*a*a...` against a long path backtracks combinatorially.

    Collapsing repeated `**/` fixed one shape and left this one: a 25-character
    scope took over 90 seconds, and the pattern comes from the repository. There
    is no way to keep unbounded wildcards and bound the runtime, so the pattern
    is bounded instead.
    """
    base = {
        "id": "WV-2026-001",
        "rule": "gitleaks:aws-access-token",
        "path": "app/config.py",
        "reason": "Reviewed placeholder.",
        "owner": "appsec@example.invalid",
        "expires_at": "2026-12-01",
        "approver": "security-lead",
    }
    base[field] = "*a" * (MAX_WILDCARDS + 1) + "X"

    with pytest.raises(ValueError, match="wildcards"):
        Waiver.model_validate(base)


def test_a_realistic_glob_stays_well_inside_the_budget():
    """The budget must not reject a scope anyone would actually write."""
    for scope in ("tests/fixtures/**", "src/**/*.py", "a/*/b/*.txt"):
        assert Waiver.model_validate(
            {
                "id": "WV-2026-001",
                "rule": "secret-type:generic-api-key",
                "path": scope,
                "reason": "Reviewed.",
                "owner": "appsec@example.invalid",
                "expires_at": "2026-12-01",
                "approver": "security-lead",
            }
        ).path


def test_the_worst_case_the_budget_allows_is_still_fast():
    """The budget is only worth having if what it permits is bounded in practice."""
    target = "a" * 400 + "b"
    start = time.perf_counter()

    assert path_matches("*a" * MAX_WILDCARDS + "X", target) is False

    assert time.perf_counter() - start < 5.0
