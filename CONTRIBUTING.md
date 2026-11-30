# Contributing to CodeTrust

Thank you for your interest in contributing to CodeTrust! This guide will help
you get started.

CodeTrust is open source under the [Apache License 2.0](LICENSE). Bug reports,
ideas, documentation fixes and code are all welcome, and no contributor
agreement is needed. See [License](#license) below for how contributions are
licensed.

## Code of Conduct

By participating in this project, you agree to maintain a respectful and
inclusive environment. Be kind, constructive, and professional in all
interactions.

## Getting Started

### Prerequisites

- Python 3.12+
- Node.js 20+ (for the VS Code extension)
- Git

### Development Setup

```bash
# Clone the repository (or your fork)
git clone https://github.com/S-Borna/codetrust.git
cd codetrust

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows

# Install with dev dependencies
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Run linter
ruff check src/ tests/
```

### Extension Development

```bash
cd extension
npm install
npm run compile
# Press F5 in VS Code to launch Extension Development Host
```

## How to Contribute

### Reporting Bugs

1. Open an issue on GitHub using the bug report template
2. Include: Python version, OS, steps to reproduce, expected vs actual behavior
3. Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue

### Suggesting Features

1. Open an issue on GitHub using the feature request template
2. Describe the use case, not just the solution
3. Be specific about which component (CLI, API, Extension, Gateway)

### Submitting Code

1. **Fork** the repository
2. **Branch** from `main`: `git checkout -b feature/your-feature`
3. **Make changes** — follow the style guide below
4. **Add tests** — all new features require tests
5. **Run checks:**

   ```bash
   ruff check src/ tests/
   pytest tests/ -v
   ```

6. **Commit** with a clear message (see Commit Messages below)
7. **Push** and open a **Pull Request**

## Style Guide

### Python

- **Formatter:** ruff (line length 100)
- **Linter:** ruff with rules: E, W, F, I, N, UP, B, SIM, TCH, RUF
- **Types:** Use type hints for all function signatures
- **Docstrings:** Google style for public functions

```python
def process_results(items: list[str], *, verbose: bool = False) -> list[dict[str, str]]:
    """Process scan results and return formatted output.

    Args:
        items: List of items to process.
        verbose: If True, include additional detail in output.

    Returns:
        List of processed results with metadata.
    """
```

### TypeScript (Extension)

- **Compiler:** tsc with strict mode
- **Style:** Follow existing patterns in `extension/src/`

### Commit Messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
feat: add Kubernetes pod security rules
fix: handle empty file in AST analyzer
docs: update CLI usage examples
test: add coverage for SARIF formatter
chore: bump tree-sitter to 0.24.0
```

## Project Structure

The codebase is organized into four main components:

- **Backend** — Python scanning engine, API, CLI, and MCP server
- **Extension** — VS Code extension (TypeScript)
- **Dashboard** — Next.js web dashboard
- **Action** — GitHub Action for CI/CD

Each component lives in its own top-level directory: `src/` (backend),
`extension/`, `dashboard/` and `action/`.

## Adding a New Rule

At a high level:

1. Add the rule definition in the backend scanning engine
2. Add the matching rule in the VS Code extension scanner
3. Add tests to maintain parity between backend and extension
4. Update rule counts across documentation

## License

CodeTrust is licensed under the [Apache License, Version 2.0](LICENSE). Unless
you state otherwise, any contribution you intentionally submit for inclusion in
the project is licensed under the same terms, as described in section 5 of the
license. No separate contributor agreement is required.

## Questions?

- Website: <https://codetrust.ai>
- Email: <contact@codetrust.ai>
