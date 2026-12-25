# Contributing

Thank you for helping improve CyberSentinel ReconX.

## Development setup

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Contribution standards

- Keep runtime dependencies in the Python standard library unless a strong need is documented.
- Add tests for new behavior and error paths.
- Preserve Python 3.10 compatibility.
- Use type hints and clear, security-conscious error handling.
- Never add secrets, real personal data, or unauthorized target data to the repository.
- Keep network behavior explicit and scoped to operator-supplied targets.

## Pull requests

Describe the change, its security implications, and the tests performed. All CI checks must pass.
