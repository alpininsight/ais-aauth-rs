# crates.io release

The crate `ais-aauth` is published to [crates.io](https://crates.io/crates/ais-aauth)
by the workflow `.github/workflows/release.yml` in this repository. The workflow
uses crates.io Trusted Publishing (OIDC): it exchanges a GitHub OIDC token for a
short-lived crates.io token. The repository stores no crates.io token.

## First version (manual)

The first version 0.0.1 is published once by hand by the owner, from the tag
`v0.0.1` on `main`, because a Trusted Publisher can only be added to a crate
that already exists. Pushing `v0.0.1` also starts `release.yml`. The job
`Verify release tag` asks crates.io whether `ais-aauth 0.0.1` already exists:

- HTTP 200: the version exists. The job `Publish to crates.io` is skipped, the
  run ends green and no environment approval is requested. The step summary
  says that version 0.0.1 is already published on crates.io and the publish is
  skipped.
- HTTP 404: the version does not exist yet. The publish job runs and waits for
  the environment approval.
- Any other status or a network error: the run fails.

If the tag `v0.0.1` is pushed before the manual publish has reached crates.io,
the check returns 404 and the publish job waits for approval. In that case the
pending deployment is rejected, not approved.

## From 0.0.2: Trusted Publishing

After the first publish, the owner adds the Trusted Publisher on crates.io:

| Field | Value |
|---|---|
| Repository owner | `alpininsight` |
| Repository name | `ais-aauth-rs` |
| Workflow filename | `release.yml` |
| Environment | `crates-io` |

Publishing a later version:

1. The release is promoted to `main` and tagged `vX.Y.Z`. The tagged commit
   must be on `main`, and `X.Y.Z` must equal `version` in `Cargo.toml`.
2. Pushing the tag starts `release.yml`.
3. `Verify release tag` checks the tag, the crate version and whether the
   version already exists on crates.io, then runs `cargo fmt --all --check`,
   `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`,
   the MSRV test on 1.88 and `cargo package --locked --list`. For a version
   that is not on crates.io yet it also runs `cargo publish --locked --dry-run`.
4. `Publish to crates.io` waits for approval on the environment `crates-io`
   (required reviewer: the owner) and then runs `cargo publish --locked`.

Published versions cannot be replaced, only yanked.
