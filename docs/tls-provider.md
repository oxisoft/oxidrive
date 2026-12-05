# TLS crypto provider: aws-lc-rs (DR-33, 2026-12-04)

## Decision

OxiDrive uses **aws-lc-rs** as the rustls crypto provider in the client, the server, the
PostgreSQL connection (sqlx) and the test certificates (rcgen). ring is no longer in the
dependency tree.

## Why

- rustls 0.23.48 deprecated `rustls::crypto::ring::default_provider` with the note "no
  support for post-quantum algorithms". Staying on it means carrying `#[expect(deprecated)]`
  until rustls drops it, then a forced move later.
- With the `prefer-post-quantum` feature, aws-lc-rs offers the hybrid **X25519MLKEM768**
  key exchange first. File contents are end-to-end encrypted anyway, but TLS still protects
  metadata (names of devices, sizes, timing, auth tokens) against "record now, decrypt later".
  For a privacy product that is worth having by default. Unit tests in `crates/server/src/tls.rs`
  and `crates/client/src/http/tls.rs` assert it stays the first group.
- One provider everywhere: sqlx has `tls-rustls-aws-lc-rs-native-roots`, rcgen has `aws_lc_rs`,
  so nothing keeps ring alive.

## Checks

- `cargo deny check`: advisories, bans, licenses and sources ok. aws-lc-sys 0.47 is licensed
  `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND ...` (the old
  OpenSSL licence is gone), all on our allow list; no new licence needed.
- The `getrandom@0.2.17` and `windows-sys@0.52.0` duplicate skips existed only for ring and
  are removed from `deny.toml`.
- Build tools: aws-lc-sys ships pregenerated bindings for Linux (x86_64, aarch64), macOS
  (x86_64, aarch64), Windows MSVC (x86_64, aarch64) and Android aarch64, and then builds with
  the `cc` crate: no cmake, no bindgen. On Windows rustls enables `prebuilt-nasm`, so nasm is
  not needed either. CI (Linux, macOS, Windows) proves the desktop targets.
- Mobile targets (DR-37, 2026-12-05): the Daily workflow builds `oxisoft-drive-client --lib`
  for `aarch64-apple-ios`, `aarch64-apple-ios-sim` (macOS runner, Xcode clang),
  `aarch64-linux-android` and `x86_64-linux-android` (Linux runner, NDK clang for API 24 as
  `CC_<target>`, `llvm-ar` as `AR_<target>`). All four are green with no extra install step:
  - Android aarch64 uses its own pregenerated bindings; iOS, the iOS simulator and Android
    x86_64 use aws-lc-sys's `universal` pregenerated bindings, so bindgen/libclang is not needed.
  - With bindings pregenerated, aws-lc-sys 0.47 picks its `cc` builder (`get_builder` in
    `builder/main.rs`: static build, no libssl, no `AWS_LC_SYS_CMAKE_BUILDER`/`NO_ASM`), so
    cmake is not needed either. The `cmake` crate is compiled as a build dependency but not
    used. (The runner images do ship cmake and libclang; the selection logic, not their
    absence, is what shows they are unused.)
  - What a target does need: the Rust target (`rustup target add`) and a C compiler for it
    (Xcode on macOS, the Android NDK; the bundled SQLite of sqlx needs the same).
  - Library only: nothing is linked into an app yet, so app packaging (cargo-ndk, xcframework)
    is the mobile client's own work.
- Cost: a C library (AWS-LC) compiled in, so a longer clean build and a somewhat larger
  binary than ring. Acceptable for the post-quantum default.

## Rejected: stay on ring

ring would keep the build pure (no C toolchain beyond what ring needs) and the binary a bit
smaller, but it has no post-quantum key exchange and rustls is steering away from it.
