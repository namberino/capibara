# Contributing to Capibara

Contributions are welcome: rules, packs, and plugins, and changes to Capibara itself.

## Rules and packs

Rules don't need to live in this repository. Write them in a pack of your own, publish it as a Git repository, and add it to the shared index, [github.com/namberino/capibara-index](https://github.com/namberino/capibara-index), so that others can find it. [docs/rule-authors.md](docs/rule-authors.md) explains how, from a first rule to a signed pack. Changes to the starter pack in [examples/packs/starter](examples/packs/starter) should stay small examples of the rule language.

## Changes to Capibara

Open an issue first for large changes, so that the design can be discussed before the work. [docs/design.md](docs/design.md) describes the architecture and the reasons for it.

Before opening a pull request:

- Run `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
- Add tests for the change. Tests that need the test programs call `capibara_testdata::require!()`, and `scripts/build-testdata.sh` builds the programs, which the repository doesn't contain.
- Write commit messages with a summary line in the imperative mood, ending with a period, and a body that explains why.
- Add only dependencies that are widely used and maintained, under licenses that the test in `crates/capibara-cli/tests/licenses.rs` allows.

## Reporting security problems

Capibara reads hostile files, so a crash, a hang, or a way for a file or a pack to escape its limits is a security problem. Report it privately through GitHub's security advisories of this repository rather than in a public issue.
