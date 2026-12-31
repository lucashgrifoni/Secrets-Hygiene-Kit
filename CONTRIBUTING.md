# Contributing

Use Python 3.12, 3.13, 3.14 or 3.15 in a virtual environment.

```console
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check src tests scripts examples
python -m ruff format --check src tests scripts examples
python -m build
```

CI installs the locked packages in `requirements/`. After changing a `.in` file,
update its `.txt` file with [uv](https://docs.astral.sh/uv/):

```console
cd requirements
uv pip compile --universal --python-version 3.12 --generate-hashes --emit-build-options dev.in -o dev.txt
```

uv keeps the versions that are already in the `.txt` file. To move one of them, for
example after changing a range in `pyproject.toml`, add `--upgrade-package NAME`. Add
a new requirement to `dev.in` first, and a runtime requirement of the package to
`action.in` too. CI audits all the `.txt` files as one list, so a package that they
share needs the same version in each of them. If a Dependabot security update rewrites
a file for a single platform, run the command again.

## Development boundaries

Keep detection with external scanners and credential changes with authorized
responders. Do not add scanner execution or provider mutation to the CLI.

Use synthetic fixtures. Never commit credentials, production account details
or customer data. Adapters read selected metadata and discard documented
credential fields. Redaction tests must contain a canary before asserting its
absence from output.

Changes to gate decisions need passing, blocking and malformed-input cases.
Security fixes need a regression that demonstrates the vulnerable behavior
before the change and correct behavior afterward. Use explicit dates for
expiry and freshness tests.

## Adapters and playbooks

A detector adapter implements parsing and a structural format probe under
`src/secguard/core/detectors/`. Add synthetic fixtures and tests covering
JSON, SARIF, Markdown and console output. Update the rule catalog only when
the mapping is supported by the detector's documented rule.

See [adding-playbook.md](docs/adding-playbook.md) for response guidance. A
`Vetted:` date requires a review against current provider documentation; it
does not establish that actions were exercised in an account.

## Exceptions and review

A waiver needs a reason without credential values, an owner, approver and
expiry. Protect waiver and catalog changes through repository review.
The CLI records these fields without authenticating their authors.

Open a focused pull request that describes the observable change and its
validation. `Release checks` covers Linux, Windows and macOS, installed packages
and the composite Action; `Security checks` includes dependency review. See
[SECURITY.md](SECURITY.md) for private vulnerability reporting.
