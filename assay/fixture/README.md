# Public index fixture

This is a dependency-free ordinary Rust library fixture for the public v0.2.20
index proof.

The authored paths and symbols for produced-SQLite checks are:

- `src/lib.rs`: `crate::public_root`
- `src/operations.rs`: `crate::operations::increment`

`crate::public_root` calls `crate::operations::increment` across those files.
The protected hosted integration invocation is `ledgerful -C <checkout> index
--full -q` with the public v0.2.20 binary. This fixture has not been indexed
here. No Cargo or native binary command was run.

The package is licensed under the included public proof license.
