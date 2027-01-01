# Contributing to Tripwire

Thank you for contributing! Tripwire is a pure-Python security proxy for MCP.

## Development Setup

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -e ".[dev,dashboard]"
pytest -v
ruff check src tests
```

## Adding a Detector

1. Subclass `Detector` in `src/tripwire/detectors/`.
2. Return `list[Finding]` using `doc.raw` or `doc.normalized`.
3. Register the detector in `src/tripwire/detectors/__init__.py` and `DetectorsConfig` in `src/tripwire/config.py`.
4. Add positive and negative unit tests in `tests/test_detectors.py`.

## Adding Attack or Benign Corpus Cases

1. Add inert JSON entries to `attacks/malicious/` or `attacks/benign/`.
2. Use only `.invalid`, `.test`, `.example`, or `example.com/org/net` domains and fake secrets.
3. Assign a unique `id`, valid `category`, `expected_decision`, and `split` (`"dev"` or `"holdout"`).
4. **Corpus integrity rules:** never tune detector weights against `"holdout"` cases and never special-case corpus strings. Run `tripwire test --split all` and record changes honestly in `attacks/RESULTS.md`.
