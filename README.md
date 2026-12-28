# oxidrive

Self-hosted, end-to-end encrypted file and photo sync — an open-source alternative to
Proton Drive. The server stores only encrypted data: it can read neither file contents nor
file names or folder structure.

**Status: early development.** Milestone 1 is the Rust foundation — cryptography, chunking,
formats, the sync engine, the server and a headless daemon with a CLI. Nothing is usable yet.

## Crates

| crate | purpose |
|---|---|
| `oxisoft-drive-crypto` | keys, envelopes, AEAD, signatures, hybrid post-quantum key wrapping |
| `oxisoft-drive-chunking` | keyed content-defined chunking, padding, chunk objects |
| `oxisoft-drive-proto` | wire and storage formats |
| `oxisoft-drive-core` | sans-I/O sync engine |
| `oxisoft-drive-client` | client runtime: file system, watcher, network, index, keystores |
| `oxisoft-drive-daemon` | `oxidrived` background sync daemon and `oxidrive` CLI |
| `oxisoft-drive-server` | `oxidrive-server` |
| `oxisoft-drive-server-store` | server metadata store interface, shared by the SQLite and PostgreSQL backends |
| `oxisoft-drive-server-sqlite` | SQLite metadata store |
| `oxisoft-drive-server-postgres` | PostgreSQL metadata store |
| `oxisoft-drive-sim` | deterministic simulator: several devices, long random timelines, injected failures, invariant checks |
| `oxisoft-drive-testkit` | test support: test implementations of every trait, generators, invariant checks |
| `oxisoft-drive-it` | integration tests: server and daemons in containers, random data, full verification |

## Running a server

See [docs/server.md](docs/server.md): configuration, TLS, PostgreSQL, accounts, backup and
restore.

## Verifying a release

Every tag `vX.Y.Z` is built by GitHub Actions ([release.yml](.github/workflows/release.yml))
from that tag alone, with no build cache. Each release carries, per platform, an archive, its
CycloneDX SBOM (`.cdx.json`, every crate compiled into the binaries) and a `SHA256SUMS` file.
Every file has a GitHub build provenance attestation and every archive an SBOM attestation,
both signed with Sigstore and logged in its public transparency log. Before you run a
download, check that it was built by this repository's release workflow from the tag:

```sh
gh attestation verify oxidrive-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz \
  --repo oxisoft/oxidrive \
  --signer-workflow oxisoft/oxidrive/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
gh attestation verify oxidrive-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz \
  --repo oxisoft/oxidrive --predicate-type https://cyclonedx.org/bom
sha256sum --check --ignore-missing SHA256SUMS
```

A file that fails either check did not come from this repository: do not run it.

The Linux `oxidrive-server` build is reproducible: CI builds it twice, from two different
directories with separate target dirs, and fails unless both binaries are byte-identical (every
pull request that touches the release workflow). To rebuild it yourself, check out the tag and
run, with the toolchain from `rust-toolchain.toml`, the release's own command (same package set,
so features unify the same way):

```sh
cargo build --release --locked --target x86_64-unknown-linux-gnu \
  --bins -p oxisoft-drive-daemon -p oxisoft-drive-server
```

On the runner's Ubuntu image the `oxidrive-server` inside the archive should match byte for
byte; a different system linker or libc can change the bytes.

## Development

Requires the Rust toolchain pinned in `rust-toolchain.toml` (installed automatically by
rustup) and these tools: `cargo-nextest`, `cargo-llvm-cov`, `cargo-deny`, `cargo-machete`,
`cargo-vet`, `taplo`, `actionlint`, `zizmor`.

```sh
cargo xtask ci     # exactly what CI runs; must pass with zero warnings
cargo xtask test   # lints and tests only
cargo xtask deny   # vulnerability, licence and source check
cargo xtask vet    # every dependency version audited (supply-chain/)
cargo xtask stress # long-running stress tests (#[ignore]), run nightly by CI
```

## License

[AGPL-3.0-or-later](LICENSE).
