# workflow-sentry

A small, dependency-free command-line checker for common GitHub Actions security footguns.

`workflow-sentry` scans workflow YAML files and highlights risky patterns that are easy to miss in code review:

- workflows without an explicit `permissions` block;
- third-party actions not pinned to a full commit SHA;
- use of `pull_request_target`, which deserves careful trust-boundary review;
- `contents: write` permissions;
- direct interpolation of common untrusted issue, pull-request, or comment text into a shell `run:` command.

It is designed as a fast review aid for maintainers and CI pipelines. It is **not** a complete YAML parser, a replacement for CodeQL or actionlint, or proof that a workflow is secure. Findings are heuristics and should be reviewed in context.

## Install

```bash
python -m pip install .
```

Python 3.10+; no runtime dependencies.

## Usage

Scan the current repository (automatically checks `.github/workflows` when present):

```bash
workflow-sentry .
```

Scan a single file or directory:

```bash
workflow-sentry .github/workflows/ci.yml
```

Fail CI on warnings as well as errors:

```bash
workflow-sentry --strict .
```

Exit codes: `0` no findings (or warnings in normal mode), `1` error findings or strict-mode findings.

## Example GitHub Actions integration

```yaml
name: Workflow security review
on: [pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4 # Pin to a reviewed full commit SHA in production.
      - uses: actions/setup-python@v5 # Pin to a reviewed full commit SHA in production.
        with:
          python-version: '3.12'
      - run: python -m pip install .
      - run: workflow-sentry --strict .
```

For production use, pin the actions in the example to verified full commit SHAs.

## Development

```bash
python -m pip install -e '.[dev]'
python -m pytest
```

The project intentionally starts with a narrow, auditable set of checks. Contributions that improve YAML accuracy, add safe autofix suggestions, or add regression fixtures are welcome.

## License

MIT. See [LICENSE](LICENSE).
