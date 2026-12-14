# Contributing

New checks are welcome. Every check must:

1. decide from observable behavior only, and return `warn` (with what to verify) when behavior
   cannot prove safety either way;
2. come with a self-validation test showing it **passes** the hardened target and **fails** a
   vulnerable variant in `tests/targets.py`;
3. be documented in `docs/checks.md` with what it sends and when it passes.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
ruff check src tests && ruff format --check src tests && mypy && pytest --cov
```

If you used AI assistance for a non-trivial part of a contribution, say so in the pull request.
