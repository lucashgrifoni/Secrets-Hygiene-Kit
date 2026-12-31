# Output publication and recovery

This page describes secguard 1.1.1 and later. Version 1.0.0 writes each export in
place and has no completion marker. Version 1.1.0 differs where the text below says so
and in three more points: a failure always says `some exports may have changed`, a
verification error does not name the artifact, and of two exports that are names of one
new file only the second one stays, without an error.

`scan check`, `scan normalize`, `report`, `policy show` and `incident start`
prepare UTF-8 files in exclusive temporaries in the destination directory, flush
and fsync their content, then replace the destination. A failure before
replacement preserves the previous file.

A new export gets the permissions of any new file in its directory, from the umask
or from an inherited access control list. An existing export is replaced only when
nobody gains or loses access: the new file must have the same owner, group,
permission bits and access control list, the same file attributes and integrity label
on Windows, and the same extended attributes on Linux. secguard compares them while
the new file is still empty. In the other cases it writes the existing file in place.
On Windows this includes a file marked hidden or system, which 1.0.0 refuses with `2`.
secguard also writes in place when the directory refuses new files, for a single file
mounted into a container, and for a file that another program has open on Windows.

A directory can accept new files and refuse to rename them, or refuse any later change
to them. There, a new export is written as it is created, and an existing one in
place, if it can change. If the directory also refuses to delete files, an empty
`.sg-*` file stays there for each export. An interruption while an export is written
in these ways can leave an incomplete file, which the completion marker below detects.

Other hard links to a replaced export keep the previous content. secguard refuses
with `2` to write in place through a link.

An export that you cannot write is refused with `2` before any export changes when its
permissions, an access control list or a program that does not share it for writing
denies the write. On Windows, a program can also lock part of a file or map it into
memory, which secguard notices only while writing. The command still ends with `2`,
but earlier exports can already be new and a locked file can be left empty.

Two exports with the same destination are refused with `2` before any export changes.
Two names of a file that does not exist yet can look different until the first export
is written, for example `report.json` and `REPORT.json` on macOS. The command then ends
with `2`, and that first export is new.

On macOS, secguard does not compare access control lists: a list set on the export
itself is lost when the file is replaced.

`scan check` renders every requested export, and stages those that it can replace,
before publication. A failure up to that point leaves existing exports unchanged. If a
file could not be prepared, the error says `no export changed`. Publication remains
sequential: if a later export fails, earlier files may already be new, and the error says
`some exports may have changed`. With `--minimize-metadata`, the error says neither.
Every failure returns `2` without a success summary; rerun the entire selection.
An interrupted process also requires operator review before consuming exports.

## Optional completion marker

```console
secguard scan check --input gitleaks.json --json findings.json --sarif findings.sarif --output-manifest outputs.json
secguard scan verify-outputs --manifest outputs.json
```

The marker is a separate `secguard.outputs/v1` document containing `complete`,
the preserved `gate` (`PASS` or `BLOCK`) and each artifact's absolute local path,
UTF-8 byte count and SHA-256 digest. It requires at least one file export and
cannot collide with inputs, policies or any export.

An existing marker remains valid if rendering or staging fails without changing
artifacts. Before the first artifact changes it is removed, or emptied when it has to
be written in place, and the new marker is published last. A missing or empty
marker, missing artifact or changed digest means the selected set cannot be accepted
as complete.

The gate in a marker belongs to the run that wrote it. Delete an old marker before the
check, including one that came with the checkout, and use `--output-manifest` on every
run that writes these exports. Otherwise a run that fails before writing, or one
without the option whose exports do not change, leaves a valid marker with an earlier
gate.

Verification exits `0` for a complete set, including a preserved `BLOCK`; it exits
`2` for invalid, missing or changed content, and the error names the artifact and what
is wrong with it. It opens every path that the marker names, network shares included.
It refuses an artifact that is now a link, because secguard wrote a file. It accepts a
linked directory on the way to an artifact, because the digest covers the content
behind it; version 1.1.0 refuses one below the current directory. This command checks
file integrity, not policy acceptance, provenance, authenticity or scanner coverage.
Keep the check's original exit code when using this in CI. Consumers must opt into
requiring the marker.

## Text that a CI runner reads as a command

A CI runner reads the log of a step and takes some text as a command, for example
`##[error]` on GitHub Actions and `##vso[task.complete]` on Azure Pipelines. A path, a
rule, a waiver field or a file name can contain such text. secguard prints it with a
backslash inside, as in `#\#[error]`: the runner ignores it and a reader still sees it.
JSON on stdout has `#\u0023[error]` instead, which is the same data. Versions up to
1.1.0 print the text unchanged.

Exports keep the original text, so do not print one in a CI log. The error for a wrong
command line also repeats its arguments unchanged. Do not let the shell expand file
names that a pull request can choose.

## Failure boundaries

- Existing collision and link guards still apply. They do not isolate paths
  from concurrent changes. Use an operator-controlled output directory and a
  single writer. Another command that edits an artifact makes its old marker
  fail digest verification.
- The link guard checks the export and the directories between the current directory
  and the export. It cannot do this for a path that enters a subfolder of the current
  directory through a link from outside. Version 1.1.0 also misses a linked directory
  when the path uses another name of the current directory, such as the `\\?\` prefix on
  Windows.
- There is no transaction or automatic rollback across files, directories or
  volumes. Temporary files stay on the destination filesystem; enough space
  for all staged content is required.
- Content fsync and successful replacement do not promise directory durability
  after power loss or atomic rename behavior on every network filesystem. The
  supported runtime must be validated on the filesystem actually used.
- Handled exceptions and ordinary interrupts clean up staged temporaries.
  A forced kill can leave `.sg-*` files, and so can another program that keeps one
  open on Windows. After confirming that no
  writer is running, identify the abandoned files before removing them. They
  are never completion evidence and are never reused on retry.
- A completion marker can contain sensitive local directory names. Review it
  before sharing; metadata minimization does not rewrite filesystem identity.

The Python [replace](https://docs.python.org/3.12/library/os.html#os.replace) and
[fsync](https://docs.python.org/3.12/library/os.html#os.fsync) contracts describe the
underlying operations. These are per-file guarantees.
