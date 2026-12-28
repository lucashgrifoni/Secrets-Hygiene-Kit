"""Capture Betterleaks 2.0.3 locally; no download or credential verification.

The binary is independently installed from the official release. Scanned files,
raw reports and logs stay under ignored tests/.local; only transformed fixtures
enter Git.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from capture_betterleaks_fixtures import digest, write
from regenerate_detector_fixtures import synthetic_input

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "tests/fixtures/betterleaks-2.0.3"
LOCAL = ROOT / "tests/.local"
WINDOWS_BINARY_SHA256 = "9eb36b93bae80b4b8da45aae107b036837a08e8f2cf2ca9cca517ebb82fdeaf1"
OPTIONS = ["--redact", "--exit-code", "0", "--no-banner", "--no-color", "--output"]
SAMPLE, CLEAN = synthetic_input(True), synthetic_input(False)
SECOND_VALUE = SAMPLE.partition("AWS_SECRET_ACCESS_KEY=")[2].splitlines()[0]
# --redact also masks the host name `mongo`, here in the rule and in the file name.
DATABASE = "DB=mongodb://root:" + SECOND_VALUE + "@mongo/shop\n"
# fixture: arguments, scanned file and its text, whether it holds findings, exit code
CASES = {
    "file.json": (["fs", "sample.env"], "sample.env", SAMPLE, True, 0),
    "folder.json": (["fs", "."], "sample.env", SAMPLE, True, 0),
    "history.jsonl": (["git", "."], "sample.env", SAMPLE, True, 0),
    "masked.json": (["fs", "mongo.env"], "mongo.env", DATABASE, True, 0),
    "clean.json": (["fs", "sample.env"], "sample.env", CLEAN, False, 0),
    "clean.jsonl": (["fs", "sample.env"], "sample.env", CLEAN, False, 0),
    "failed.json": (["fs", "missing.env"], "sample.env", SAMPLE, False, 1),
}
# Secrets, their digests and commit metadata, except the commit id.
SENSITIVE = re.compile(r'"(full|value|fingerprint|context|git\.(?!sha")\w+)":( ?)"(?:[^"\\]|\\.)*"')


def commit(repository: Path, data: bytes, environment: dict[str, str]) -> None:
    """Record the sample with fixed metadata, so its commit id is reproducible."""
    who = b"Synthetic <dev@example.invalid> 1760000000 +0000\n"
    stream = b"commit refs/heads/main\nauthor %scommitter %sdata 3\nadd\n" % (who, who)
    stream += b"M 100644 inline sample.env\ndata %d\n%s\n" % (len(data), data)
    options = {"cwd": repository, "env": environment, "check": True}
    subprocess.run(["git", "init", "-q", "-b", "main"], **options)
    subprocess.run(["git", "fast-import", "--quiet"], input=stream, **options)


def redact(report: str) -> str:
    """Put canaries in place of sensitive text and keep every other byte."""
    report = SENSITIVE.sub(r'"\1":\2"SECGUARD-BETTERLEAKS-CANARY-\1"', report)
    for line in SAMPLE.splitlines():
        value = line.partition("=")[2]
        if value and (value in report or digest(value.encode()) in report):
            raise SystemExit("A fixture would hold a synthetic value or its digest")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    binary = parser.parse_args().binary.resolve()
    if digest(binary.read_bytes()) != WINDOWS_BINARY_SHA256:
        raise SystemExit("This capture locks the official Windows x64 2.0.3 binary")
    environment = {
        key: value
        for key, value in os.environ.items()
        if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "PATHEXT", "COMSPEC"}
    }
    CORPUS.mkdir(exist_ok=True)
    LOCAL.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="betterleaks-2.0.3-", dir=LOCAL))
    fixtures, observations = {}, {}
    for name, (arguments, scanned, text, positive, expected_exit) in CASES.items():
        folder = work / f"{name}.input"
        folder.mkdir()
        data = text.encode()
        if arguments[0] == "git":
            commit(folder, data, environment)
        else:
            (folder / scanned).write_bytes(data)
        command = [*arguments, *OPTIONS, f"../{name}"]
        result = subprocess.run(
            [str(binary), *command],
            cwd=folder,
            env=environment,
            capture_output=True,
            timeout=60,
            check=False,
        )
        (work / f"{name}.log").write_bytes(result.stdout + result.stderr)
        if result.returncode != expected_exit:
            raise SystemExit(f"Producer {name} finished with exit {result.returncode}")
        raw = (work / name).read_bytes()
        fixtures[name] = redact(raw.decode()).encode()
        scan = json.loads(raw if name.endswith(".json") else raw.splitlines()[-1])["scan"]
        if scan["betterleaks_version"] != "2.0.3" or bool(scan["num_findings"]) != positive:
            raise SystemExit(f"Producer {name} is not the expected version or result")
        observations[name] = {
            "kind": "captured-producer-output-with-redaction-canaries",
            "argv": ["betterleaks", *command],
            "exit_code": result.returncode,
            "input_sha256": digest(data),
            "raw_sha256": digest(raw),
            "fixture_sha256": digest(fixtures[name]),
            "finding_count": scan["num_findings"],
            "state": scan["state"],
            "validation_enabled": False,
        }
    for name, content in fixtures.items():
        (CORPUS / name).write_bytes(content)
    write(
        CORPUS / "provenance.json",
        {
            "schema": "secguard.betterleaks-fixtures/v1",
            "version": "2.0.3",
            "source": "https://github.com/betterleaks/betterleaks/releases/tag/v2.0.3",
            "binary_sha256": WINDOWS_BINARY_SHA256,
            "archive_sha256": "16a54819cfa171e42f71ff2814ae88c4bd6d29761b53d2c62b0d0b50f059b2f6",
            "platform": "windows/amd64",
            "captured_at": datetime.now(UTC).isoformat(),
            "script_sha256": digest(Path(__file__).read_bytes()),
            "cases": observations,
            "scope": "Local synthetic input only; default rule pack; no provider verification",
        },
    )
    print(f"Betterleaks 2.0.3 corpus captured: {', '.join(CASES)}; validation disabled")


if __name__ == "__main__":
    main()
