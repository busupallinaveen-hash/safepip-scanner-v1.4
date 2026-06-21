# Contributing to safe-pip

Thank you for your interest in contributing! This document covers how to set
up a development environment, run tests, and submit changes.

---

## Development setup

```bash
# Clone and install in editable mode with dev dependencies
git clone https://github.com/safe-pip/safe-pip
cd safe-pip
pip install -e ".[dev]"

# Set your Anthropic API key (required for scanner tests that call Claude)
export ANTHROPIC_API_KEY=sk-ant-...
```

## Running tests

```bash
# All tests
pytest

# Specific file
pytest tests/test_cli.py -v

# With coverage
pip install pytest-cov
pytest --cov=safe_pip --cov-report=term-missing
```

## Linting

```bash
pip install ruff
ruff check safe_pip/ tests/ --select E,F,W --ignore E501
```

## Project structure

```
safe_pip/
├── __init__.py      # version
├── cli.py           # Click CLI — all commands
├── scanner.py       # Core pipeline: PyPI → typosquat → OSV → AI
├── typosquat.py     # Levenshtein similarity engine + threat DB
├── osv.py           # OSV CVE database client
├── pypistats.py     # pypistats.org download stats client
├── policy.py        # Rule evaluation engine + config loader
├── display.py       # Rich terminal UI
├── db.py            # SQLite persistence layer
├── sarif.py         # SARIF 2.1.0 report generator
└── py.typed         # PEP 561 marker

tests/
├── test_build.py    # Package metadata + CLI smoke tests
├── test_cli.py      # CLI command tests (Click test runner)
└── test_db.py       # SQLite layer tests (in-memory DB)
```

## Adding a new scanning signal

1. Add your logic to `scanner.py` (fetch data) or `typosquat.py` (similarity)
2. Pass the result into `_build_prompt()` so Claude sees it
3. Add a corresponding policy `condition` string to `policy.py`
4. Add a stage label to `display.STAGE_LABELS`
5. Write tests in `tests/test_cli.py` or a new `tests/test_<module>.py`

## Adding a new CLI command

1. Define a new `@main.command()` in `cli.py`
2. Add it to the `--help` assertion in `tests/test_build.py::TestCLIIntegration::test_help_flag`
3. Document it in `README.md` and `CHANGELOG.md`

## Submitting a pull request

1. Fork the repo and create a feature branch: `git checkout -b feat/my-feature`
2. Make your changes and ensure all tests pass: `pytest`
3. Ensure lint passes: `ruff check safe_pip/ tests/ --select E,F,W --ignore E501`
4. Update `CHANGELOG.md` under `[Unreleased]`
5. Open a PR — the CI pipeline will run automatically

## Reporting bugs

Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md).
Please include the output of `safe-pip --version` and the full error message.

## Security issues

Do **not** open a public issue for security vulnerabilities. Email the
maintainers directly — contact details are in the GitHub repository.
