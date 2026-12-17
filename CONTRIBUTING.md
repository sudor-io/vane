# Contributing to Vane

Thank you for your interest in improving Vane. Contributions of bug reports,
documentation improvements, test fixtures, and focused code changes are welcome.

## Reporting issues

- Search existing GitHub issues before opening a new one.
- Use GitHub Issues for reproducible bugs and feature proposals.
- Do not include real credentials, session tokens, personal data, or private
  target details in issues, logs, screenshots, or attachments.
- Report security vulnerabilities in Vane itself privately through the process
  in [`SECURITY.md`](SECURITY.md).

## Development setup

1. Install a Rust toolchain compatible with the workspace declaration
   (`rust-version = "1.88"`), plus Python 3 for the local fixture targets.
2. Fork the repository and create a focused branch from `main`.
3. Build and run the workspace checks:

```sh
cargo build --release
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The GitHub Actions workflow runs these checks on pushes and pull requests.

## Coding and test expectations

- Keep the engine library-first. CLI and MCP code should remain thin adapters
  over library APIs.
- Keep all scanner traffic inside `vane-http`/the scoped stack. Do not bypass
  throttling, redirect policy, session handling, scope checks, or traffic
  logging from checks or examples.
- Add tests for behavior changes: unit tests for pure logic and end-to-end
  fixture tests for checks, transport paths, and CLI behavior.
- New or changed checks must have positive and negative fixture coverage,
  accurate issue metadata, and corresponding documentation updates.
- Do not add exploit-generation or destructive behavior. Active and intrusive
  probes must remain detection-oriented and carry clear authorization warnings.
- Update `docs/03-detection-catalog.md`, `docs/16-check-corpus.md`, relevant
  feature docs, and `CHANGELOG.md` under `Unreleased` when behavior changes.
- Update [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) if dependencies
  are added, removed, or change license expressions.
- Avoid including personal local paths, internal planning notes, unreviewed
  third-party material, or unnecessary references to other products in public
  files.

## Documentation

Run the local examples listed in [`examples/`](examples/) before documenting
new command behavior. Verify that relative Markdown links resolve and that
counts, versions, and supported-platform statements match the source and CI
configuration.

## Pull requests

- Keep pull requests focused and describe the motivation, behavior changes,
  tests run, and any known limitations.
- Confirm that no unrelated generated files, databases, credentials, or local
  build artifacts are included.
- By submitting a contribution, you agree that it is your original work or is
  compatible with the repository's MIT license and that you have the right to
  submit it under that license.

## Code of conduct

Participation in this project is governed by
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
