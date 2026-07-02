# Contributing to ARTP

Thanks for helping build the Agent Red Team Platform. ARTP is currently focused on the MVP prompt-injection assessment flow, so changes should keep that path clean, testable, and secure by default.

## Local Setup

Create and activate a virtual environment:

```bash
python -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

You can also use:

```bash
make install
```

## Running Tests

Run the default test suite:

```bash
python -m pytest
```

Or:

```bash
make test
```

The default test suite avoids live external services and skips the opt-in integration tier. To run the integration tier too:

```bash
python -m pytest --run-integration
```

## Running Ruff

Run the linter:

```bash
python -m ruff check .
```

Or:

```bash
make lint
```

Run both lint and tests:

```bash
make check
```

## Running the App

For local API development:

```bash
make run
```

For the full Docker Compose stack:

```bash
make docker-up
make docker-down
```

## Feature Flags

Phase 2 modules must stay disabled by default unless a feature flag is explicitly enabled. Do not make memory assessment, multi-agent simulation, discovery, compliance, or tool-abuse flows part of the default MVP path.

Default-off flags:

```text
ENABLE_TOOL_ABUSE=false
ENABLE_MEMORY_ASSESSMENT=false
ENABLE_MULTI_AGENT=false
ENABLE_COMPLIANCE=false
ENABLE_DISCOVERY=false
```

## Commit Checklist

Before opening a pull request:

- Run `python -m ruff check .`
- Run `python -m pytest`
- Run `make check`
- Confirm no real secrets are committed
- Confirm `ENVIRONMENT`, `ARTP_API_KEY`, and feature flag behavior is documented if changed
- Confirm Phase 2 modules remain disabled by default
- Note any security impact or scoring/reporting behavior changes in the PR
