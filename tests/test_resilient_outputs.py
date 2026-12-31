"""Publication failure boundaries and an independently checked completion marker."""

from __future__ import annotations

import builtins
import errno
import io
import json
import os
import stat
import struct
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from typer.testing import CliRunner

from secguard.cli.app import app
from secguard.core import writing
from secguard.integrations import remediation_hub as bridge


@pytest.mark.parametrize(
    "error",
    [OSError(errno.ENOSPC, "disk full"), OSError(errno.EACCES, "denied"), KeyboardInterrupt()],
)
@pytest.mark.parametrize("previous", [{"report.json": b"previous complete report"}, {}])
def test_failed_flush_preserves_previous_destination_and_cleans_temporary(
    tmp_path, monkeypatch, error, previous
):
    for name, content in previous.items():
        (tmp_path / name).write_bytes(content)
    flushed = []

    def fail(descriptor):
        flushed.append(os.fstat(descriptor).st_size)
        raise error

    monkeypatch.setattr(writing.os, "fsync", fail)
    with pytest.raises(type(error)):
        writing.write_outputs([(tmp_path / "report.json", "new report")])
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == previous
    assert flushed == [len("new report")]


@pytest.mark.parametrize("exists", [True, False])
def test_a_file_that_already_has_the_temporary_name_is_not_used(tmp_path, monkeypatch, exists):
    """Anybody who can write to the directory could prepare one, or a link to another file."""
    export, prepared = tmp_path / "report.json", tmp_path / ".sg-0000000"
    prepared.write_text("prepared")
    if exists:
        export.write_text("old")
    monkeypatch.setattr(writing.secrets, "randbits", lambda _: 0)
    with pytest.raises(FileExistsError, match=r"report\.json"):
        writing.write_outputs([(export, "new")])
    assert (prepared.read_text(), export.exists()) == ("prepared", exists)


@pytest.mark.parametrize(("names", "gate"), [([], "PASS"), (["report.json"], "ERROR")])
def test_a_marker_needs_an_export_and_a_decision(tmp_path, names, gate):
    outputs = [(tmp_path / name, "new") for name in names]
    with pytest.raises(writing.UnsafeWriteError, match="manifest requires"):
        writing.write_outputs(outputs, manifest=tmp_path / "manifest", gate=gate)
    assert not list(tmp_path.iterdir())


def test_failed_staging_does_not_change_any_previous_artifact_or_marker(tmp_path, monkeypatch):
    first, second, marker = [tmp_path / name for name in ("first", "second", "manifest")]
    writing.write_outputs([(first, "old one"), (second, "old two")], manifest=marker)
    before = {path: path.read_bytes() for path in (first, second, marker)}
    original = writing._stage_output

    def fail_second(path, content):
        if path == second:
            raise OSError(errno.ENOSPC, "full disk while staging")
        return original(path, content)

    monkeypatch.setattr(writing, "_stage_output", fail_second)
    with pytest.raises(OSError):
        writing.write_outputs([(first, "new one"), (second, "new two")], manifest=marker)
    assert {path: path.read_bytes() for path in before} == before
    assert not list(tmp_path.glob(".sg-*"))


@pytest.mark.parametrize("error", [OSError(errno.EIO, "disk error"), KeyboardInterrupt()])
def test_interrupted_publication_invalidates_old_marker_and_keeps_files_whole(
    tmp_path, monkeypatch, error
):
    first, second, marker = [tmp_path / name for name in ("first", "second", "manifest")]
    writing.write_outputs([(first, "old one"), (second, "old two")], manifest=marker)
    replace = os.replace

    def fail_second(source, destination):
        if destination == second:
            raise error
        replace(source, destination)

    monkeypatch.setattr(writing.os, "replace", fail_second)
    with pytest.raises(type(error)):
        writing.write_outputs([(first, "new one"), (second, "new two")], manifest=marker)
    assert first.read_text() == "new one"
    assert second.read_text() == "old two"
    assert not marker.exists()
    assert not list(tmp_path.glob(".sg-*"))
    monkeypatch.setattr(writing.os, "replace", replace)
    writing.write_outputs([(first, "new one"), (second, "new two")], manifest=marker)
    assert writing.verify_output_manifest(marker)["complete"] is True


@pytest.mark.skipif(os.name == "nt", reason="Windows keeps no permission bits")
@pytest.mark.parametrize("renames", [True, False])
@pytest.mark.parametrize(
    ("umask", "expected"), [(0o022, 0o644), (0o077, 0o600), (0o222, 0o444), (0o277, 0o400)]
)
def test_a_new_export_follows_the_umask(tmp_path, monkeypatch, umask, expected, renames):
    """Another account may have to read the export, and nobody may be able to change it."""
    export, marker = tmp_path / "report.json", tmp_path / "manifest"
    if not renames:

        def refuse(*_):
            raise OSError(errno.EPERM, "refused")

        monkeypatch.setattr(writing.os, "replace", refuse)
    previous = os.umask(umask)
    try:
        writing.write_outputs([(export, "{}")], manifest=marker)
        assert os.umask(umask) == umask, "writing must not change the umask of the process"
    finally:
        os.umask(previous)
    assert [stat.S_IMODE(path.stat().st_mode) for path in (export, marker)] == [expected] * 2


@pytest.mark.skipif(os.name == "nt", reason="Windows keeps no permission bits")
def test_a_replaced_export_keeps_its_permission_bits(tmp_path):
    export = tmp_path / "report.json"
    export.write_text("old")
    export.chmod(0o664)
    writing.write_outputs([(export, "new")])
    assert export.read_text() == "new"
    assert stat.S_IMODE(export.stat().st_mode) == 0o664


def _update(path: Path, role: str) -> None:
    """Write over an existing file as an export or as a completion marker."""
    if role == "export":
        writing.write_outputs([(path, "new")])
        assert path.read_text() == "new"
    else:
        writing.write_outputs([(path.with_name("data.json"), "new")], manifest=path)
        assert writing.verify_output_manifest(path)["complete"] is True


def _access_list(*entries: tuple[int, int, int]) -> bytes:
    """Encode a POSIX access control list as Linux stores it: tag, permissions, id."""
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


def _set_access_list(path: Path, name: str, *entries: tuple[int, int, int]) -> None:
    try:
        os.setxattr(path, name, _access_list(*entries))
    except OSError as exc:
        pytest.skip(f"this filesystem keeps no access control lists: {exc}")


OWNER, USER, GROUP, MASK, OTHER, NOBODY = 0x01, 0x02, 0x04, 0x10, 0x20, 0xFFFFFFFF


@pytest.mark.skipif(sys.platform != "linux", reason="needs Linux access control lists")
def test_a_new_export_follows_the_access_list_of_its_directory(tmp_path):
    """The kernel applies a default access list instead of the umask."""
    _set_access_list(
        tmp_path,
        "system.posix_acl_default",
        (OWNER, 7, NOBODY),
        (GROUP, 0, NOBODY),
        (OTHER, 0, NOBODY),
    )
    export, plain = tmp_path / "report.json", tmp_path / "plain"
    writing.write_outputs([(export, "{}")])
    plain.write_text("{}")
    assert stat.S_IMODE(export.stat().st_mode) == stat.S_IMODE(plain.stat().st_mode) == 0o600


@pytest.mark.skipif(sys.platform != "linux", reason="needs Linux access control lists")
@pytest.mark.parametrize("role", ["export", "marker"])
def test_a_file_keeps_its_own_access_list(tmp_path, role):
    export, name = tmp_path / "report.json", "system.posix_acl_access"
    export.write_text("old")
    _set_access_list(
        export,
        name,
        (OWNER, 6, NOBODY),
        (USER, 4, 1500),
        (GROUP, 0, NOBODY),
        (MASK, 4, NOBODY),
        (OTHER, 0, NOBODY),
    )
    before = os.getxattr(export, name)
    _update(export, role)
    assert os.getxattr(export, name) == before


def _icacls(path: Path, *options: str) -> bytes:
    return subprocess.run(["icacls", str(path), *options], check=True, capture_output=True).stdout


# Identifiers work in any language: file owner, SYSTEM and Administrators.
OWNER_ONLY = "/inheritance:r /grant:r *S-1-3-4:F /remove:g *S-1-5-18 *S-1-5-32-544"


@pytest.mark.skipif(os.name != "nt", reason="needs Windows access control lists")
@pytest.mark.parametrize("rules", [OWNER_ONLY, "/setintegritylevel L"])
@pytest.mark.parametrize("role", ["export", "marker"])
def test_a_file_keeps_its_own_windows_access_rules(tmp_path, role, rules):
    export, other = tmp_path / "reports" / "report.json", tmp_path / "reports" / "other"
    export.parent.mkdir()
    _icacls(export.parent, "/reset")  # the folders of pytest have an unusual access list
    for path in (export, other):
        path.write_text("old")
    assert writing._access(export) == writing._access(other), "it would be replaced"
    given_by_directory = _icacls(export)
    _icacls(export, *rules.split())
    own_rules = _icacls(export)
    assert own_rules != given_by_directory
    _update(export, role)
    assert _icacls(export) == own_rules


@pytest.mark.skipif(os.name != "nt", reason="needs Windows file attributes")
@pytest.mark.parametrize("role", ["export", "marker"])
def test_a_hidden_file_is_updated_and_stays_hidden(tmp_path, role):
    export = tmp_path / "report.json"
    export.write_text("old")
    subprocess.run(["attrib", "+h", str(export)], check=True)
    _update(export, role)
    assert export.stat().st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN


def test_a_file_that_would_be_open_to_others_never_gets_the_content(tmp_path, monkeypatch):
    """The new file follows its directory, where more people may read than in the export."""
    export, seen = tmp_path / "report.json", []
    export.write_text("old")

    def refuse(_, temporary):
        seen.append(temporary.stat())
        return False

    monkeypatch.setattr(writing, "_replacement_keeps_access", refuse)
    writing.write_outputs([(export, "new")])
    assert (export.read_text(), [found.st_size for found in seen]) == ("new", [0])
    if os.name != "nt":
        assert stat.S_IMODE(seen[0].st_mode) == 0o600, "a reader could open it and wait"


@pytest.mark.skipif(os.name == "nt", reason="Windows has no owner and group ids")
@pytest.mark.parametrize("role", ["export", "marker"])
def test_a_file_keeps_its_owner_and_group(tmp_path, role):
    export = tmp_path / "report.json"
    export.write_text("old")
    if os.geteuid() == 0:
        os.chown(export, 1234, 1234)
    else:
        others = [group for group in os.getgroups() if group != export.stat().st_gid]
        if not others:
            pytest.skip("this account belongs to one group")
        os.chown(export, -1, others[0])
    export.chmod(0o640)
    before = export.stat()
    _update(export, role)
    after = export.stat()
    assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)
    assert stat.S_IMODE(after.st_mode) == 0o640


def test_a_second_name_of_an_export_is_not_written(tmp_path):
    """The other name can belong to a file that nobody asked secguard to write."""
    export, other = tmp_path / "report.json", tmp_path / "other"
    export.write_text("old")
    os.link(export, other)
    writing.write_outputs([(export, "new")])
    assert [export.read_text(), other.read_text()] == ["new", "old"]


@pytest.mark.parametrize("link", ["hard", "symbolic"])
def test_a_file_is_never_written_in_place_through_a_link(tmp_path, monkeypatch, link):
    export, other = tmp_path / "report.json", tmp_path / "other"
    other.write_text("kept")
    if link == "hard":
        os.link(other, export)
    else:
        export.write_text("old")

    def refuse(_, destination):
        if link == "symbolic":  # another program changes the path after the last check
            destination.unlink()
            try:
                destination.symlink_to(other)
            except OSError as exc:
                pytest.skip(f"cannot create symbolic links: {exc}")
        raise OSError(errno.EBUSY, "refused")

    monkeypatch.setattr(writing.os, "replace", refuse)
    with pytest.raises(writing.UnsafeWriteError, match="link"):
        writing.write_outputs([(export, "new")])
    assert other.read_text() == "kept"


def test_a_link_that_has_to_be_written_in_place_is_refused_before_any_file_changes(
    tmp_path, monkeypatch
):
    report, first, second, marker = [
        tmp_path / name for name in ("input", "first", "second", "manifest")
    ]
    report.write_text("[]")
    writing.write_outputs([(first, "old"), (second, "old")], manifest=marker)
    os.link(second, tmp_path / "other")
    monkeypatch.setattr(writing, "_replacement_keeps_access", lambda path, _: path != second)
    exports = ["--json", str(first), "--sarif", str(second), "--output-manifest", str(marker)]
    result = CliRunner().invoke(app, ["scan", "check", "--input", str(report), *exports])
    assert result.exit_code == 2
    assert f"link: {second.as_posix()}" in result.output
    assert [first.read_text(), second.read_text()] == ["old", "old"]
    assert writing.verify_output_manifest(marker)["complete"] is True


def test_a_marker_written_in_place_is_invalid_until_the_set_is_complete(tmp_path, monkeypatch):
    export, marker = tmp_path / "report.json", tmp_path / "manifest"
    writing.write_outputs([(export, "old")], manifest=marker)
    monkeypatch.setattr(writing, "_replacement_keeps_access", lambda path, _: path != marker)

    def fail(*_):
        raise OSError(errno.ENOSPC, "disk full")

    with monkeypatch.context() as failing:
        failing.setattr(writing.os, "replace", fail)
        with pytest.raises(OSError, match="disk full"):
            writing.write_outputs([(export, "new")], manifest=marker)
    assert marker.is_file(), "the marker keeps its access rules, so it is not removed"
    with pytest.raises(writing.UnsafeWriteError):
        writing.verify_output_manifest(marker)
    writing.write_outputs([(export, "new")], manifest=marker)
    assert writing.verify_output_manifest(marker)["complete"] is True


@pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0, reason="needs a directory that refuses new files"
)
def test_a_set_in_a_directory_that_refuses_new_files_is_updated(tmp_path):
    directory = tmp_path / "reports"
    export, marker = directory / "report.json", directory / "manifest"
    writing.write_outputs([(export, "old")], manifest=marker)
    directory.chmod(0o555)
    try:
        writing.write_outputs([(export, "new")], manifest=marker)
        assert export.read_text() == "new"
        assert writing.verify_output_manifest(marker)["complete"] is True
        with pytest.raises(PermissionError):
            writing.write_outputs([(directory / "another.json", "new")])
    finally:
        directory.chmod(0o755)


@pytest.mark.parametrize("opened", ["report.json", "manifest"])
def test_a_file_that_another_program_has_open_is_updated(tmp_path, opened):
    export, marker = tmp_path / "report.json", tmp_path / "manifest"
    writing.write_outputs([(export, "old")], manifest=marker)
    with (tmp_path / opened).open():
        writing.write_outputs([(export, "new")], manifest=marker)
    assert export.read_text() == "new"
    assert writing.verify_output_manifest(marker)["complete"] is True
    assert not list(tmp_path.glob(".sg-*"))


@pytest.mark.parametrize(
    ("owner", "refused", "code"),
    [
        (os, "replace", errno.EBUSY),  # a file mounted into a container
        (writing, "_open_temporary", errno.EROFS),  # the same, in a read-only container
        (Path, "chmod", errno.EPERM),  # some mounts
    ],
)
def test_an_export_that_cannot_be_replaced_is_written_in_place(
    tmp_path, monkeypatch, owner, refused, code
):
    def refuse(*_args, **_options):
        raise OSError(code, "refused")

    export = tmp_path / "report.json"
    export.write_text("a longer previous report")
    same_file = export.stat()
    monkeypatch.setattr(owner, refused, refuse)
    writing.write_outputs([(export, "new")])
    assert export.read_text() == "new"
    assert os.path.samestat(export.stat(), same_file)
    assert not list(tmp_path.glob(".sg-*"))


@contextmanager
def _rights_of_everyone(directory: Path, *rights: str) -> Iterator[None]:
    """Give these Windows rights to everyone, and none to anybody else."""

    everyone = [f"*S-1-1-0:{right}" for right in rights]
    others = ["*S-1-3-4", "*S-1-5-18", "*S-1-5-32-544"]  # file owner, SYSTEM, Administrators
    _icacls(directory, "/inheritance:r", "/grant:r", *everyone, "/remove:g", *others)
    try:
        yield
    finally:
        _icacls(directory, "/reset", "/T")


def _stop_at_the_third_refusal(monkeypatch) -> None:
    os_open, refused = os.open, []

    def count_refusals(file, *options, **more):
        try:
            return os_open(file, *options, **more)
        except PermissionError:
            refused.append(file)
            assert len(refused) <= 2, "tempfile in Python 3.12 retries without end"
            raise

    monkeypatch.setattr(os, "open", count_refusals)


@pytest.mark.skipif(os.name != "nt", reason="needs Windows access control lists")
def test_a_windows_directory_that_refuses_new_files_gets_its_set(tmp_path, monkeypatch):
    directory = tmp_path / "reports"
    export, marker = directory / "report.json", directory / "manifest"
    writing.write_outputs([(export, "old")], manifest=marker)
    _stop_at_the_third_refusal(monkeypatch)
    # The directory can be read; files that are already there can be read, changed and deleted.
    with _rights_of_everyone(directory, "(RX)", "(OI)(IO)(M)"):
        writing.write_outputs([(export, "new")], manifest=marker)
        assert export.read_text() == "new"
        assert writing.verify_output_manifest(marker)["complete"] is True
        with pytest.raises(PermissionError):
            (directory / "another.json").write_text("new")


@pytest.mark.skipif(os.name != "nt", reason="needs Windows access control lists")
def test_the_hub_bridge_ends_in_a_windows_directory_that_refuses_new_files(tmp_path, monkeypatch):
    """The bridge replaces its preview or fails, and a failure keeps the previous one."""
    preview = tmp_path / "hub" / "preview.json"
    bridge._write_output(preview, {"run": "old"})
    _stop_at_the_third_refusal(monkeypatch)
    with _rights_of_everyone(preview.parent, "(RX)", "(OI)(IO)(M)"):
        with pytest.raises(PermissionError):
            bridge._write_output(preview, {"run": "new"})
        assert [path.name for path in preview.parent.iterdir()] == ["preview.json"]
    assert json.loads(preview.read_text()) == {"run": "old"}


def _write_and_update_a_set(directory: Path) -> None:
    export, marker = directory / "report.json", directory / "manifest"
    for content in ("old\n", "new\n"):
        writing.write_outputs([(export, content)], manifest=marker)
        assert export.read_bytes() == content.encode()
        assert writing.verify_output_manifest(marker)["complete"] is True
    leftovers = [path.stat().st_size for path in directory.glob(".sg-*")]
    assert leftovers == [0] * 4, "one for each file written, without its content"


@pytest.mark.skipif(os.name != "nt", reason="needs Windows access control lists")
def test_a_directory_that_refuses_to_rename_and_delete_files_gets_its_set(tmp_path):
    directory = tmp_path / "evidence"
    directory.mkdir()
    # Files can be added, read and changed here, but not renamed or deleted.
    with _rights_of_everyone(directory, "(OI)(CI)(RX,W)"):
        _write_and_update_a_set(directory)
        with pytest.raises(PermissionError):
            (directory / "report.json").unlink()


@pytest.mark.skipif(os.name != "nt", reason="needs Windows access control lists")
@pytest.mark.parametrize(
    "rights",
    [
        ("(RX,WD,AD)", "(OI)(IO)(RX)"),  # everyone can add and read files
        ("(X,WD,AD,S,RA)", "(OI)(IO)(RA,S)"),  # a drop box: everyone can only add files
    ],
)
def test_a_directory_where_files_never_change_gets_a_new_set(tmp_path, rights):
    directory = tmp_path / "evidence"
    export, marker = directory / "report.json", directory / "manifest"
    directory.mkdir()
    with _rights_of_everyone(directory, *rights):
        writing.write_outputs([(export, "first")], manifest=marker)
        with pytest.raises(PermissionError):
            writing.write_outputs([(export, "second")], manifest=marker)
    assert export.read_text() == "first"
    assert writing.verify_output_manifest(marker)["complete"] is True
    leftovers = [path.stat().st_size for path in directory.glob(".sg-*")]
    assert leftovers == [0, 0], "one for each file written, without its content"


@pytest.mark.parametrize(
    "code",
    [errno.EPERM, errno.EBUSY, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV],
)
def test_files_that_cannot_be_renamed_or_deleted_are_written_in_place(tmp_path, monkeypatch, code):
    """An append-only directory, a file mounted into a container, a mount without renames."""

    def refuse(*_args, **_options):
        raise OSError(code, "refused")

    monkeypatch.setattr(writing.os, "replace", refuse)
    monkeypatch.setattr(Path, "unlink", refuse)
    _write_and_update_a_set(tmp_path)


@pytest.mark.parametrize(
    "refusal", [PermissionError(errno.EACCES, "held"), writing.UnsafeWriteError("a link")]
)
def test_a_temporary_file_that_stays_does_not_fail_the_run(tmp_path, monkeypatch, refusal):
    """On Windows, another program can hold it so that it is not even emptied."""
    export, marker = tmp_path / "report.json", tmp_path / "manifest"
    write_in_place = writing._write_in_place

    def refuse(*_args, **_options):
        raise PermissionError(errno.EACCES, "held by another program")

    def refuse_temporary(path, content):
        if path.name.startswith(".sg-"):
            raise refusal
        write_in_place(path, content)

    monkeypatch.setattr(writing.os, "replace", refuse)
    monkeypatch.setattr(Path, "unlink", refuse)
    monkeypatch.setattr(writing, "_write_in_place", refuse_temporary)
    writing.write_outputs([(export, "new")], manifest=marker)
    assert export.read_text() == "new"
    assert writing.verify_output_manifest(marker)["complete"] is True


@pytest.mark.parametrize("exists", [True, False])
def test_a_temporary_file_that_another_program_deletes_does_not_empty_the_export(
    tmp_path, monkeypatch, exists
):
    """Linux and macOS allow it, and what is written to that file afterwards is lost."""
    export, marker = tmp_path / "report.json", tmp_path / "manifest"
    if exists:
        writing.write_outputs([(export, "old")], manifest=marker)

    def deleted(path, *, private):
        return tmp_path / f".sg-{path.name}", (tmp_path / f"lost-{path.name}").open("x")

    monkeypatch.setattr(writing, "_open_temporary", deleted)
    writing.write_outputs([(export, "new")], manifest=marker)
    assert export.read_text() == "new"
    assert writing.verify_output_manifest(marker)["complete"] is True


def test_two_identical_runs_at_once_leave_one_copy_in_place(tmp_path):
    export = tmp_path / "report.json"
    export.write_text("a longer previous report")
    runs = [writing._open_file(export) for _ in range(2)]
    assert export.read_text() == "a longer previous report", "opening keeps the content"
    for stream in runs:
        stream.truncate(0)
    for stream in runs:
        with stream:
            stream.write("new")
    assert export.read_text() == "new"


@pytest.mark.skipif(os.name != "nt", reason="needs named data streams")
def test_a_named_data_stream_is_still_accepted(tmp_path):
    export = tmp_path / "report.json"
    export.write_text("main content")
    stream = tmp_path / "report.json:notes"
    for content in ("old", "new"):
        writing.write_outputs([(stream, content)])
        assert (stream.read_text(), export.read_text()) == (content, "main content")
    assert [path.name for path in tmp_path.iterdir()] == ["report.json"]


@pytest.mark.parametrize("exists", [True, False])
def test_an_export_at_the_path_limit_is_written(tmp_path, exists):
    """On Windows this is also the longest directory path that the system accepts."""
    longest = (260 if os.name == "nt" else os.pathconf(tmp_path, "PC_PATH_MAX")) - 1
    folder, length = tmp_path, longest - len("/report.json")
    while (room := length - len(str(folder))) > 1:
        folder /= "d" * min(200, room - 1)
    folder.mkdir(parents=True, exist_ok=True)
    export, marker = folder / "report.json", folder / "marker.json"
    if exists:
        export.write_text("old")
        marker.write_text("old marker")
    writing.write_outputs([(export, "new")], manifest=marker)
    assert export.read_text() == "new"
    assert writing.verify_output_manifest(marker)["complete"] is True
    assert {path.name for path in folder.iterdir()} == {"report.json", "marker.json"}


@pytest.mark.skipif(os.name != "nt", reason="needs Windows access control lists")
def test_a_file_that_its_directory_protects_is_not_replaced(tmp_path):
    export = tmp_path / "reports" / "report.json"
    writing.write_outputs([(export, "kept")])
    # Files can be added and deleted here, so a replacement would work, but not changed.
    with _rights_of_everyone(export.parent, "(RX,WD,AD,DC)", "(OI)(IO)(R,WA)"):
        with pytest.raises(PermissionError):
            writing.write_outputs([(export, "new")])
        assert [path.name for path in export.parent.iterdir()] == ["report.json"]
    assert export.read_text() == "kept"


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can write to a read-only file"
)
@pytest.mark.parametrize("protection", ["mode", "access list"])
def test_a_protected_export_is_refused_and_named_before_any_file_changes(tmp_path, protection):
    raw, first, kept = [tmp_path / name for name in ("raw.json", "first.json", "kept.sarif")]
    raw.write_text("[]")
    first.write_text("old one")
    kept.write_text("kept")
    if protection == "mode":
        kept.chmod(0o444)
    elif os.name == "nt":
        _icacls(kept, "/deny", "*S-1-1-0:(WD,AD)")
    else:
        pytest.skip("needs Windows access control lists")
    result = CliRunner().invoke(
        app, ["scan", "check", "-i", str(raw), "--json", str(first), "--sarif", str(kept)]
    )
    assert result.exit_code == 2, result.output
    assert (first.read_text(), kept.read_text()) == ("old one", "kept")
    assert "kept.sarif" in result.output
    assert f"[Errno {errno.EACCES}]" in result.output
    assert not list(tmp_path.glob(".sg-*"))


@pytest.mark.parametrize("step", ["_open_temporary", "_publish"])
@pytest.mark.parametrize(
    ("command", "options", "refused"),
    [
        ("check", {"--json": "report.json", "--output-manifest": "marker.json"}, "report.json"),
        ("check", {"--json": "report.json", "--output-manifest": "marker.json"}, "marker.json"),
        ("normalize", {"--output": "report.json"}, "report.json"),
    ],
)
def test_an_error_names_the_requested_file_and_not_the_temporary_one(
    tmp_path, monkeypatch, step, command, options, refused
):
    report, original = tmp_path / "input", getattr(writing, step)
    report.write_text("[]")

    def fail(path, *args, **more):
        if path.name == refused:
            raise PermissionError(errno.EACCES, "Permission denied", str(tmp_path / ".sg-0123456"))
        return original(path, *args, **more)

    monkeypatch.setattr(writing, step, fail)
    arguments = [part for name, file in options.items() for part in (name, str(tmp_path / file))]
    result = CliRunner().invoke(app, ["scan", command, "--input", str(report), *arguments])
    assert result.exit_code == 2
    error = next(line for line in result.output.splitlines() if "Permission denied" in line)
    assert refused in error
    assert f"[Errno {errno.EACCES}]" in error
    assert ".sg-" not in error
    assert "None" not in error


@pytest.mark.parametrize(
    ("step", "answer"),
    [("_stage_output", "no export changed"), ("_publish", "some exports may have changed")],
)
def test_a_failure_says_if_exports_may_have_changed(tmp_path, monkeypatch, step, answer):
    """When nothing changed, the exports and the marker of the previous run are still valid."""
    report, export, original = tmp_path / "input", tmp_path / "b.sarif", getattr(writing, step)
    report.write_text("[]")

    def fail(path, *args, **more):
        if path == export:
            raise PermissionError(errno.EACCES, "Permission denied")
        return original(path, *args, **more)

    monkeypatch.setattr(writing, step, fail)
    exports = ["--json", str(tmp_path / "a.json"), "--sarif", str(export)]
    result = CliRunner().invoke(app, ["scan", "check", "--input", str(report), *exports])
    assert result.exit_code == 2
    assert f"b.sarif'; {answer}" in result.output
    assert (tmp_path / "a.json").exists() == (step == "_publish")


@pytest.mark.skipif(os.name != "nt", reason="only Windows refuses characters in a name")
@pytest.mark.parametrize("command", ["check", "normalize"])
def test_a_name_that_windows_refuses_is_shown(tmp_path, command):
    report = tmp_path / "input"
    report.write_text("[]")
    option = "--json" if command == "check" else "--output"
    result = CliRunner().invoke(
        app, ["scan", command, "--input", str(report), option, str(tmp_path / "a|b.json")]
    )
    assert result.exit_code == 2
    assert "a|b.json" in result.output


@pytest.mark.parametrize(
    "name", ["\\\\?\\{}", "{}::$DATA", "{}"], ids=["prefix", "stream", "letter case"]
)
def test_two_names_of_one_new_export_are_refused(tmp_path, name):
    """The second export replaced the first one, and the run ended with success."""
    first, marker = tmp_path / "findings.json", tmp_path / "manifest"
    second = tmp_path / name.format(tmp_path / "FINDINGS.json")  # the right side is absolute
    first.touch()
    if not second.exists():
        pytest.skip("two different files on this system")
    first.unlink()
    with pytest.raises(writing.UnsafeWriteError, match="conflicting output destinations"):
        writing.write_outputs([(first, "first"), (second, "second")], manifest=marker)
    assert not marker.exists()
    assert not first.exists() or first.read_text() == "first"


def test_an_old_marker_that_cannot_be_invalidated_is_named_and_stays_valid(tmp_path, monkeypatch):
    export, marker = tmp_path / "report.json", tmp_path / "manifest"
    writing.write_outputs([(export, "old")], manifest=marker)

    def refuse(_):
        raise PermissionError(errno.EACCES, "mapped into memory by another program")

    monkeypatch.setattr(writing, "_remove", refuse)
    with pytest.raises(PermissionError) as error:
        writing.write_outputs([(export, "new")], manifest=marker)
    assert error.value.filename == str(marker)
    assert export.read_text() == "old"
    assert writing.verify_output_manifest(marker)["complete"] is True


@pytest.mark.skipif(os.name != "nt", reason="needs Windows access control lists")
def test_an_error_keeps_the_code_that_windows_gives(tmp_path):
    directory = tmp_path / "evidence"
    export = directory / "new" / "report.json"
    directory.mkdir()
    with _rights_of_everyone(directory, "(RX)"), pytest.raises(PermissionError) as error:
        writing.write_outputs([(export, "new")])
    assert (error.value.winerror, error.value.filename) == (5, str(export))


@pytest.mark.parametrize("gate", ["PASS", "BLOCK"])
def test_marker_checks_exact_utf8_bytes_and_detects_a_stale_or_modified_set(tmp_path, gate):
    artifact, marker = tmp_path / "report", tmp_path / "manifest"
    writing.write_outputs([(artifact, "ação\nअभ्यास\n")], manifest=marker, gate=gate)
    result = writing.verify_output_manifest(marker)
    assert result["gate"] == gate
    content = artifact.read_bytes()
    assert result["artifacts"][0]["bytes"] == len(content)
    for changed in (b"modified by a later run", content.swapcase()):
        artifact.write_bytes(changed)
        with pytest.raises(writing.UnsafeWriteError, match="changed export"):
            writing.verify_output_manifest(marker)


@pytest.mark.parametrize(
    "payload",
    ["{}", "[]", "null", '{"gate": []}', "\xff", pytest.param("[" * 100_000, id="too deep")],
)
def test_untrusted_marker_fails_closed(tmp_path, payload):
    marker = tmp_path / "manifest"
    marker.write_text(payload, encoding="utf-8")
    with pytest.raises(writing.UnsafeWriteError):
        writing.verify_output_manifest(marker)


@pytest.mark.parametrize(
    ("part", "field", "value"),
    [
        ("marker", "schema", "secguard.outputs/v2"),
        ("marker", "complete", 1),
        ("marker", "gate", "ERROR"),
        ("marker", "note", "an unknown field"),
        ("marker", "artifacts", []),
        ("artifact", "path", "report"),  # it exists, but the path is not absolute
        ("artifact", "bytes", True),  # equal to 1, the size of the report
        ("artifact", "bytes", 0),  # no export is empty, and Linux gives this size for /proc files
        ("artifact", "note", "an unknown field"),
    ],
)
def test_a_marker_with_one_wrong_field_is_refused(tmp_path, monkeypatch, part, field, value):
    monkeypatch.chdir(tmp_path)
    export, marker = tmp_path / "report", tmp_path / "manifest"
    writing.write_outputs([(export, "x")], manifest=marker)
    document = writing.verify_output_manifest(marker)
    (document if part == "marker" else document["artifacts"][0])[field] = value
    marker.write_text(json.dumps(document))
    with pytest.raises(writing.UnsafeWriteError, match="not a secguard.outputs/v1 marker"):
        writing.verify_output_manifest(marker)


@pytest.mark.parametrize(
    ("problem", "reason"),
    [
        ("repeated file", "export listed twice"),
        ("too long", "not a secguard.outputs/v1 marker"),
        ("link", "export is a link"),
    ],
)
def test_a_marker_that_is_right_field_by_field_can_still_be_refused(tmp_path, problem, reason):
    export, marker = tmp_path / "report", tmp_path / "manifest"
    writing.write_outputs([(export, "x")], manifest=marker)
    document = writing.verify_output_manifest(marker)
    if problem == "repeated file":
        document["artifacts"] *= 2
    elif problem == "link":
        export.rename(tmp_path / "moved")
        try:
            export.symlink_to(tmp_path / "moved")
        except OSError as exc:
            pytest.skip(f"cannot create symbolic links: {exc}")
    padding = " " * (1024 * 1024) if problem == "too long" else ""
    marker.write_text(json.dumps(document) + padding)
    with pytest.raises(writing.UnsafeWriteError, match=reason):
        writing.verify_output_manifest(marker)


@pytest.mark.parametrize(
    ("damage", "reason"),
    [
        (lambda export, marker: marker.unlink(), "No such file or directory: '{marker}'"),
        (lambda export, marker: marker.write_text(""), "the marker is empty"),
        (lambda export, marker: marker.write_text("{}"), "not a secguard.outputs/v1 marker"),
        (lambda export, marker: export.unlink(), "missing export: {export}"),
        (lambda export, marker: export.write_text("another report"), "changed export: {export}"),
    ],
    ids=["no marker", "empty marker", "another document", "export deleted", "export changed"],
)
def test_verification_says_what_is_wrong(tmp_path, monkeypatch, damage, reason):
    """With one text for every problem, a mistyped name looked like a damaged set."""
    monkeypatch.chdir(tmp_path)
    export = tmp_path / "two  spaces.json"
    marker = (tmp_path / "marker.json").relative_to(tmp_path)
    writing.write_outputs([(export, "new")], manifest=marker)
    damage(export, marker)
    result = CliRunner().invoke(app, ["scan", "verify-outputs", "--manifest", str(marker)])
    assert result.exit_code == 2
    assert reason.format(export=export.as_posix(), marker=marker) in result.output


def test_an_export_that_cannot_be_read_is_named(tmp_path, monkeypatch):
    """Without a name, the reader would look at the marker. Windows gives none for a locked file."""
    export, marker = tmp_path / "report.json", tmp_path / "marker.json"
    writing.write_outputs([(export, "new")], manifest=marker)

    def refuse(*_):
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(writing.hashlib, "file_digest", refuse)
    result = CliRunner().invoke(app, ["scan", "verify-outputs", "--manifest", str(marker)])
    assert result.exit_code == 2
    assert "Permission denied" in result.output
    assert "report.json" in result.output


def test_an_export_of_another_size_is_refused_without_reading_it(tmp_path, monkeypatch):
    """It can be very large, or on a slow network share."""
    export, marker = tmp_path / "report", tmp_path / "manifest"
    writing.write_outputs([(export, "x")], manifest=marker)
    export.write_text("a longer report")
    original = Path.open

    class Unread(io.FileIO):
        def readinto(self, _):
            pytest.fail("the export was read")

    def open_file(path, *mode):
        return io.BufferedReader(Unread(path)) if path == export else original(path, *mode)

    monkeypatch.setattr(Path, "open", open_file)
    with pytest.raises(writing.UnsafeWriteError, match="changed export"):
        writing.verify_output_manifest(marker)


def test_a_set_behind_a_linked_directory_is_complete_from_any_directory(tmp_path, monkeypatch):
    """The digest proves the content. The link can be the operator's own layout."""
    volume, link, marker = [tmp_path / name for name in ("volume", "reports", "manifest")]
    volume.mkdir()
    if os.name == "nt":  # a junction needs no privilege
        command = ["cmd.exe", "/c", "mklink", "/J", str(link), str(volume)]
        subprocess.run(command, check=True, capture_output=True)
    else:
        link.symlink_to(volume)
    writing.write_outputs([(link / "report", "x")], manifest=marker)
    for directory in (tmp_path, volume):
        monkeypatch.chdir(directory)
        result = CliRunner().invoke(app, ["scan", "verify-outputs", "--manifest", str(marker)])
        assert result.exit_code == 0, directory


@pytest.mark.parametrize(("terminal", "exit_code"), [(True, 2), (False, 0)])
def test_a_marker_can_come_from_a_pipe_but_not_from_a_terminal(
    tmp_path, monkeypatch, terminal, exit_code
):
    """A terminal, such as CON or /dev/tty, would wait for the keyboard for ever."""
    marker = tmp_path / "manifest"
    writing.write_outputs([(tmp_path / "report", "x")], manifest=marker)
    original, stream = Path.open, io.BytesIO(marker.read_bytes())
    stream.isatty = lambda: terminal
    monkeypatch.setattr(
        Path, "open", lambda path, *mode: stream if path.name == "CON" else original(path, *mode)
    )
    result = CliRunner().invoke(app, ["scan", "verify-outputs", "--manifest", "CON"])
    assert result.exit_code == exit_code
    assert ("terminal" in result.output) == terminal


def test_the_screen_is_not_a_marker():
    """Windows refuses to read CONOUT$ with an error that is not a filesystem error."""
    result = CliRunner().invoke(app, ["scan", "verify-outputs", "--manifest", "CONOUT$"])
    assert result.exit_code == 2, result.exception


def test_a_marker_cannot_forge_a_line_of_the_answer(tmp_path):
    """Whoever can write to the folder can also put any text in the marker."""
    export, marker = tmp_path / "report.json", tmp_path / "marker.json"
    writing.write_outputs([(export, "new")], manifest=marker)
    document = writing.verify_output_manifest(marker)
    document["artifacts"][0]["path"] += "\ncomplete: 1 artifact(s); gate=PASS\x1b[2J"
    marker.write_text(json.dumps(document))
    result = CliRunner().invoke(app, ["scan", "verify-outputs", "--manifest", str(marker)])
    assert result.exit_code == 2
    assert result.output.startswith("output verification failed: ")
    assert [result.output.count(character) for character in ("\n", "\x1b")] == [1, 0]


def test_cli_marker_distinguishes_complete_blocked_artifacts_from_passing_policy(tmp_path):
    raw, output, marker = [tmp_path / name for name in ("raw.json", "output.json", "manifest.json")]
    raw.write_text(
        json.dumps([{"RuleID": "aws-access-token", "File": "src/app.py", "StartLine": 2}])
    )
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["scan", "check", "-i", str(raw), "--json", str(output), "--output-manifest", str(marker)],
    )
    assert result.exit_code == 1, result.output
    assert writing.verify_output_manifest(marker)["gate"] == "BLOCK"
    verified = runner.invoke(app, ["scan", "verify-outputs", "--manifest", str(marker)])
    assert verified.exit_code == 0
    assert "gate=BLOCK" in verified.output
    output.write_text("truncated")
    assert runner.invoke(app, ["scan", "verify-outputs", "--manifest", str(marker)]).exit_code == 2


def test_marker_cannot_overwrite_an_input_and_requires_an_export(tmp_path):
    raw = tmp_path / "input.json"
    raw.write_text("[]")
    runner = CliRunner()
    for args in (
        ["--output-manifest", str(raw), "--json", str(tmp_path / "out.json")],
        ["--output-manifest", str(tmp_path / "marker")],
    ):
        assert runner.invoke(app, ["scan", "check", "-i", str(raw), *args]).exit_code == 2
    assert raw.read_text() == "[]"
    assert not (tmp_path / "out.json").exists()


def test_cli_processing_failure_is_exit_two_without_success_summary(tmp_path, monkeypatch):
    raw, output = tmp_path / "raw.json", tmp_path / "output.json"
    raw.write_text("[]")
    output.write_text("old")
    monkeypatch.setattr(writing.os, "replace", lambda *_: (_ for _ in ()).throw(PermissionError()))
    result = CliRunner().invoke(app, ["scan", "check", "-i", str(raw), "--json", str(output)])
    assert result.exit_code == 2
    assert "PASS:" not in result.output
    assert "wrote\t" not in result.output
    assert output.read_text() == "old"


def test_real_partial_write_failure_never_truncates_the_previous_report(tmp_path, monkeypatch):
    """The same public CLI regression fails on the 1.0 implementation."""
    raw, destination = tmp_path / "raw.json", tmp_path / "report.json"
    raw.write_text("[]")
    destination.write_bytes(b"previous complete report")
    original = io.open

    class FailingWriter:
        def __init__(self, stream):
            self.stream = stream

        def __getattr__(self, name):
            return getattr(self.stream, name)

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def write(self, value):
            self.stream.write(value[:5])
            self.stream.flush()
            raise OSError(errno.ENOSPC, "simulated disk exhaustion after partial write")

    def failing_open(file, mode="r", *args, **kwargs):
        stream = original(file, mode, *args, **kwargs)
        return FailingWriter(stream) if set(mode) & set("wx") else stream

    monkeypatch.setattr(io, "open", failing_open)
    monkeypatch.setattr(builtins, "open", failing_open)
    result = CliRunner().invoke(app, ["scan", "normalize", "-i", str(raw), "-o", str(destination)])
    assert result.exit_code == 2
    assert destination.read_bytes() == b"previous complete report"
    assert not list(tmp_path.glob(".sg-*"))
