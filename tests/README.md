Unit and integration tests live next to the code (`crates/*/src/tests.rs`, `crates/bedrock-data-cli/tests/cli.rs`) and
run with `cargo test --workspace`.

This directory holds the real-binary validation:

* `reference/bds-1.26.66.1-linux.json` – maintainer-supplied reference values (data, not used by the code).
* `validate-local-bds.sh [path]` – runs the inspector on a local BDS executable and compares each computed value to the reference.
