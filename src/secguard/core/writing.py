"""Symlink safety for every file secguard writes.

secguard runs inside a checkout it did not create, in CI, against content a
pull request controls. A symlinked output path — or a symlinked directory on
the way to it — turns `--sarif reports/secguard.sarif` into a write somewhere
the caller never named. Checking only the final component is not enough: the
last hop can be an ordinary file inside a directory that is itself a link.

The check stops at the working directory. Above it the layout belongs to the
operator who launched the run, and on some systems the temp directory is a
symlink by design; below it, the tree is whatever the checkout contains.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import IO

# How a system refuses to rename or delete a file: it is mounted into a container, open in
# another program on Windows, in a directory that allows neither, or (EINVAL) a named data
# stream of a Windows file. The second line is for mounts without these operations.
_CANNOT_MOVE = {
    *(errno.EBUSY, errno.EACCES, errno.EPERM, errno.EINVAL),
    *(errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV),
}


class UnsafeWriteError(Exception):
    """Raised for a linked, unusable, or conflicting output destination."""


@contextmanager
def _named(path: Path) -> Iterator[None]:
    """Name the destination in an error, which can come from its temporary file."""
    try:
        yield
    except OSError as exc:
        code = getattr(exc, "winerror", None)
        # Windows has its own code for some errors. With None here, Python prints "WinError None".
        windows = () if code is None else (code,)
        raise OSError(exc.errno, exc.strerror, str(path), *windows) from exc


def _open_file(path: Path, *, new: bool = False) -> IO[str]:
    """Open a file for writing and keep its content, which mode "w" would drop.

    On Linux and macOS, a file that this creates is private to the account that
    runs secguard.
    """
    # O_CREAT is there for existing files too: with it, Linux can refuse one that another
    # account left in a shared directory such as /tmp.
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if new else 0)
    return os.fdopen(os.open(path, flags, 0o600), "w", encoding="utf-8", newline="\n")


def _open_temporary(path: Path, *, private: bool) -> tuple[Path, IO[str]]:
    """Create an exclusive file beside the destination.

    A file that is not private follows the umask or the access list of its directory,
    like any new file. ``tempfile`` is not used because Python 3.12 on Windows retries
    without end in a directory that refuses new files.
    """
    # Windows accepts directories of up to 247 characters and files of up to 259, so a
    # name of 11 characters fits in every directory that can hold the export.
    name = path.parent / f".sg-{secrets.randbits(28):07x}"
    if private:
        return name, _open_file(name, new=True)
    return name, name.open("x", encoding="utf-8", newline="\n")


def _windows_access(path: Path) -> bytes:
    """Return the owner, group, access control list and integrity label on Windows."""
    import ctypes

    read = ctypes.WinDLL("advapi32", use_last_error=True).GetFileSecurityW
    rules = 1 | 2 | 4 | 16  # *_SECURITY_INFORMATION, in the order above
    size = ctypes.c_ulong()
    read(str(path), rules, None, 0, ctypes.byref(size))
    descriptor = ctypes.create_string_buffer(size.value)
    if not read(str(path), rules, descriptor, size, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    return descriptor.raw


def _access(path: Path) -> tuple[object, ...]:
    """Return what decides who can open a file."""
    information = path.stat()
    details: object = None
    if os.name == "nt":
        details = information.st_file_attributes, _windows_access(path)
    elif hasattr(os, "listxattr"):  # Linux keeps access control lists and labels here
        details = {name: os.getxattr(path, name) for name in os.listxattr(path)}
    return information.st_uid, information.st_gid, stat.S_IMODE(information.st_mode), details


def _replacement_keeps_access(path: Path, temporary: Path) -> bool:
    """Copy the permission bits, then check that nobody gains or loses access."""
    try:
        temporary.chmod(path.stat().st_mode & 0o777)
        return _access(temporary) == _access(path)
    except OSError:  # some mounted filesystems refuse chmod or hide access lists
        return False


def _opens_again(path: Path) -> bool:
    """Tell whether a file that was just created can still be changed."""
    try:
        # Without O_CREAT: a file that another program deleted must not come back empty.
        os.close(os.open(path, os.O_WRONLY))
    except OSError:
        return False
    return True


def _stage_output(path: Path, content: str) -> Path | None:
    """Prepare a UTF-8 file that can replace the destination.

    Return None when the destination has to be written directly: a replacement is
    a new file, and it would change who can open this one, or its directory
    refuses new files or any change to them.
    """
    assert_output_paths([path], [])
    exists = _stat_if_present(path) is not None
    if exists:
        # Replacing a file needs no write permission on it, and os.access does not see
        # access lists or other programs on Windows.
        _open_file(path).close()
    path.parent.mkdir(parents=True, exist_ok=True)
    assert_output_paths([path], [])
    try:
        temporary, stream = _open_temporary(path, private=exists)
    except OSError as exc:
        if exists and exc.errno in {errno.EACCES, errno.EPERM, errno.EROFS}:
            return None
        raise
    try:
        with stream:
            # Checked while the file is empty: more people could read the content there, or
            # the directory could keep that copy, without a way to delete or empty it.
            if exists:
                replaces = _replacement_keeps_access(path, temporary)
            else:
                replaces = _opens_again(temporary)
            if replaces:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        if replaces:
            return temporary
    except BaseException:
        _discard(temporary)
        raise
    _discard(temporary)
    return None


def _through_a_link(path: Path) -> UnsafeWriteError:
    return UnsafeWriteError(f"refusing to write through a link: {path.as_posix()}")


def _write_in_place(path: Path, content: str) -> None:
    """Write a file, unless the path leads to one with another name."""
    with _open_file(path) as stream:
        opened = os.fstat(stream.fileno())
        if opened.st_nlink > 1 or not os.path.samestat(opened, path.lstat()):
            raise _through_a_link(path)
        stream.truncate(0)
        stream.write(content)


def _remove(path: Path) -> None:
    """Delete a file, or empty it when it cannot be deleted."""
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        if exc.errno not in _CANNOT_MOVE:
            raise
        _write_in_place(path, "")


def _discard(temporary: Path) -> None:
    """Delete a temporary file. One that stays does not change the result of the run."""
    with suppress(OSError, UnsafeWriteError):
        _remove(temporary)


def _publish(path: Path, content: str, temporary: Path | None) -> None:
    """Replace the destination, or write it directly when it cannot be replaced."""
    if temporary is not None:
        try:
            os.replace(temporary, path)
            return
        except OSError as exc:
            if exc.errno not in _CANNOT_MOVE:
                raise
    try:
        # Like any new file, it follows the umask or its directory. Nobody may be able to
        # open it a second time, so it gets its content here.
        stream = path.open("x", encoding="utf-8", newline="\n")
    except FileExistsError:
        _write_in_place(path, content)
    else:
        with stream:
            stream.write(content)


def write_outputs(
    outputs: list[tuple[Path, str]], *, manifest: Path | None = None, gate: str = "PASS"
) -> None:
    """Stage all content, publish each file, publish an optional completion marker last.

    Each replace preserves its old destination on failure. A destination that
    cannot be replaced without changing who can open it is written in place.
    Several files do not form a transaction. A marker from an earlier run is
    removed or emptied before the first file changes, so a partially published set
    never retains a valid marker. No concurrent writer or power-loss/directory-
    durability guarantee is made. An error has a note that says if exports may
    have changed.
    """
    destinations = [path for path, _ in outputs]
    staged: list[tuple[Path, str, Path | None]] = []
    effect = "no export changed"
    try:
        assert_output_paths([*destinations, *([manifest] if manifest is not None else [])], [])
        if manifest is not None and (not outputs or gate not in {"PASS", "BLOCK"}):
            raise UnsafeWriteError(
                "a completion manifest requires file exports and a valid decision"
            )
        for path, content in outputs:
            with _named(path):
                staged.append((path, content, _stage_output(path, content)))
        if manifest is not None:
            payload = {
                "schema": "secguard.outputs/v1",
                "complete": True,
                "gate": gate,
                "artifacts": [
                    {
                        "path": path.absolute().as_posix(),
                        "bytes": len(content.encode("utf-8")),
                        "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
                    }
                    for path, content in outputs
                ],
            }
            marker = json.dumps(payload, indent=2) + "\n"
            with _named(manifest):
                staged.append((manifest, marker, _stage_output(manifest, marker)))
        # Recheck the whole set after directory creation and staging, before
        # invalidating a previous completion marker or publishing anything.
        assert_output_paths([path for path, _, _ in staged], [])
        for path, _, temporary in staged:
            information = _stat_if_present(path)
            if temporary is None and information is not None and information.st_nlink > 1:
                raise _through_a_link(path)
        if manifest is not None:
            _, _, replacement = staged[-1]
            with _named(manifest):
                if replacement is not None:
                    _remove(manifest)
                elif _stat_if_present(manifest) is not None:  # it keeps its own access rules
                    _write_in_place(manifest, "")
        for index, (path, content, temporary) in enumerate(staged):
            assert_output_paths([path], [])
            # Two names of one new file can look different until the first export exists.
            if any(_same_destination(path, name) for name, _, _ in staged[:index]):
                raise UnsafeWriteError(f"conflicting output destinations: {path.as_posix()}")
            effect = "some exports may have changed; rerun all exports"
            with _named(path):
                _publish(path, content, temporary)
    except (OSError, UnsafeWriteError) as exc:
        exc.add_note(effect)
        raise
    finally:
        for _, _, temporary in staged:
            if temporary is not None:
                _discard(temporary)


def verify_output_manifest(path: Path) -> dict:
    """Verify a bounded completion marker and every named artifact without writing."""
    with _named(path), path.open("rb") as stream:
        # CON and /dev/tty would wait for the keyboard. Checked after opening, because on
        # Windows stat() alone uses up a named pipe that serves one reader.
        if stream.isatty():
            raise UnsafeWriteError("the marker is a terminal or another device, not a file")
        raw = stream.read(1024 * 1024 + 1)
    if not raw:
        raise UnsafeWriteError("the marker is empty, so its run did not finish")
    try:
        if len(raw) > 1024 * 1024:
            raise ValueError
        document = json.loads(raw)
        if (
            not isinstance(document, dict)
            or set(document) != {"schema", "complete", "gate", "artifacts"}
            or document["schema"] != "secguard.outputs/v1"
            or document["complete"] is not True
            or document["gate"] not in {"PASS", "BLOCK"}
            or not isinstance(document["artifacts"], list)
            or not 1 <= len(document["artifacts"]) <= 1000
        ):
            raise ValueError
        for item in document["artifacts"]:
            if (
                not isinstance(item, dict)
                or set(item) != {"path", "bytes", "sha256"}
                or not isinstance(item["path"], str)
                or not Path(item["path"]).is_absolute()
                or type(item["bytes"]) is not int
                or item["bytes"] < 1  # no export is empty
                or not isinstance(item["sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is None
            ):
                raise ValueError
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise UnsafeWriteError("not a secguard.outputs/v1 marker") from exc
    seen: set[Path] = set()
    for item in document["artifacts"]:
        name = item["path"]
        artifact = Path(name)
        if artifact in seen:
            raise UnsafeWriteError(f"export listed twice: {name}")
        seen.add(artifact)
        # secguard wrote a file here, not a link. A directory above it can be a link by design,
        # and the digest covers the content behind that one.
        if is_link(artifact):
            raise UnsafeWriteError(f"export is a link: {name}")
        if not artifact.is_file():
            raise UnsafeWriteError(f"missing export: {name}")
        with _named(artifact), artifact.open("rb") as stream:
            # A file of another size is not read: it can be very large.
            if (
                os.fstat(stream.fileno()).st_size != item["bytes"]
                or hashlib.file_digest(stream, "sha256").hexdigest() != item["sha256"]
            ):
                raise UnsafeWriteError(f"changed export: {name}")
    return document


def assert_output_paths(outputs: list[Path], protected: list[Path]) -> None:
    """Check every export destination before the caller starts writing.

    Protected paths are read inputs and may legitimately be links. Only output
    paths receive the write guard. This detects present path conflicts, not
    concurrent changes, write permissions, or failures after writing begins.
    """
    for output in outputs:
        # Keep the original spelling: resolving first can hide `link/..`.
        assert_writable(output)
        _assert_file_destination(output)

    for index, output in enumerate(outputs):
        for previous in outputs[:index]:
            if _same_destination(output, previous):
                raise UnsafeWriteError(
                    "conflicting output destinations: "
                    f"{previous.as_posix()} and {output.as_posix()}"
                )
            resolved = _resolved_path(output)
            previous_resolved = _resolved_path(previous)
            if resolved.is_relative_to(previous_resolved) or previous_resolved.is_relative_to(
                resolved
            ):
                raise UnsafeWriteError(
                    "output destinations cannot be a file and its descendant: "
                    f"{previous.as_posix()} and {output.as_posix()}"
                )
        for source in protected:
            if _same_destination(output, source):
                raise UnsafeWriteError(
                    f"output conflicts with an input or policy file: {output.as_posix()}"
                )


def _assert_file_destination(path: Path) -> None:
    """Reject existing non-file destinations and non-directory ancestors."""
    # Walk from the root so `file/child` is rejected at the regular-file
    # ancestor before probing a descendant raises platform-specific errors.
    for parent in reversed(path.absolute().parents):
        information = _stat_if_present(parent)
        if information is not None and not stat.S_ISDIR(information.st_mode):
            raise UnsafeWriteError(f"output ancestor is not a directory: {parent.as_posix()}")
    information = _stat_if_present(path)
    if information is not None and not stat.S_ISREG(information.st_mode):
        raise UnsafeWriteError(f"output destination is not a regular file: {path.as_posix()}")


def _same_destination(first: Path, second: Path) -> bool:
    """Compare lexical/resolved aliases, then existing-file identity."""
    if Path(os.path.abspath(first)) == Path(os.path.abspath(second)):
        return True
    if _resolved_path(first) == _resolved_path(second):
        return True
    first_information = _stat_if_present(first)
    second_information = _stat_if_present(second)
    return (
        first_information is not None and second_information is not None and first.samefile(second)
    )


def _stat_if_present(path: Path) -> os.stat_result | None:
    """Allow absent paths while propagating access and other filesystem errors."""
    try:
        return path.stat()
    except FileNotFoundError:
        return None


def _resolved_path(path: Path) -> Path:
    try:
        return path.resolve()
    except RuntimeError as exc:
        # Python 3.12 reports resolution loops as RuntimeError rather than OSError.
        raise UnsafeWriteError(f"cannot resolve output or input path: {path.as_posix()}") from exc


def assert_writable(path: Path) -> None:
    """Raise when a path, or a directory leading to it, is a link."""
    # Check exactly the path the writer will open. A quoted '~' is a literal
    # directory for Path.write_text, so expanding it here would guard another file.
    target = path

    if os.name == "nt" and str(target).startswith("\\??\\"):
        # Windows opens \??\C:\work as C:\work. Python sees a folder with the name `??`, so the
        # check below would find no link.
        raise UnsafeWriteError(f"the prefix /??/ is not supported: {target.as_posix()}")

    if is_link(target):
        raise UnsafeWriteError(f"refusing to write through a symlink: {target.as_posix()}")

    for parent in _parents_within_working_directory(target):
        if is_link(parent):
            raise UnsafeWriteError(
                f"refusing to write through a symlinked directory: {parent.as_posix()}"
            )


def is_link(path: Path) -> bool:
    """Return whether a path redirects elsewhere, by symlink or by junction.

    `Path.is_symlink()` is False for a Windows directory junction, which
    redirects exactly the same way and is the form `mklink /J` produces — and
    the one an unprivileged account can create, so it is the likelier of the
    two to appear in a checkout.
    """
    return path.is_symlink() or os.path.isjunction(path)


def _parents_within_working_directory(target: Path) -> list[Path]:
    """Return the target's ancestors that sit under the current working directory.

    Every comparison here is lexical. Resolving a path would follow the symlink
    this module exists to detect, so a link pointing outside the tree would be
    judged "not inside the tree" and skipped — exactly backwards. The exception
    is the working directory itself, because it can have more than one name.
    """
    try:
        root = Path.cwd()
    except OSError:  # pragma: no cover - unreadable working directory
        return []

    absolute = target if target.is_absolute() else root / target
    if not absolute.is_relative_to(root):
        # The same directory can be given as \\?\C:\work, as //work or through a link.
        for name in reversed(absolute.parents):
            with suppress(OSError):  # missing, or closed to this account
                if name.samefile(root):
                    root = name
                    break
    # The OS traverses `link/..` through the link first. Preserve those
    # components while checking; normpath would hide that redirect.
    return [parent for parent in absolute.parents if parent.is_relative_to(root) and parent != root]
