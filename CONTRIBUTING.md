# Contributing

Thank you for contributing to File Integrity Monitor (FIM).

## Development Setup

```bash
git clone https://github.com/Jaswanth2609/file-integrity-monitor.git
cd file-integrity-monitor
python3 -m venv venv && source venv/bin/activate
pip install -e ".[dev]"
```

## Checks Before Opening a Pull Request

1. Run the full test suite:
   ```bash
   pytest
   # or without pytest:
   python3 -m unittest discover -s tests -p "test_*.py"
   ```
2. Verify formatting, linting, and static security checks:
   ```bash
   black --check .
   ruff check .
   bandit -r src/fim -ll
   ```
3. Add regression tests for any bug fix or security hardening change.
4. Keep documentation in `docs/` in sync when modifying CLI flags, config keys, or HTTP endpoints.

## Reporting Security Vulnerabilities

Please review [SECURITY.md](SECURITY.md) rather than opening a public issue for security vulnerabilities.
