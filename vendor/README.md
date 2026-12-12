# Rust dependency patches

Both directories contain the upstream library source from crates.io,
the MIT notice and a reduced Cargo manifest. Test targets, examples,
benchmarks, development dependencies and readme paths are omitted.
Source comparisons allow repository LF normalization.

* `loro-delta` 1.19.0 uses `heapless` 0.9.4 in place of 0.8.0.
  Archive SHA-256 is `6145e8f26d6b3d8ff2f35799daca72645bff643abd13144fdd28990b75a61c1e`.
  The license ships in the archive.
* `serde_columnar` 0.3.14 enables `postcard/alloc` with default
  features disabled. This removes unused `heapless` 0.7.17 and
  `atomic-polyfill` 1.0.3.
  Archive SHA-256 is `2a16e404f17b16d0273460350e29b02d76ba0d70f34afdc9a4fa034c97d6c6eb`.
  The [MIT license](https://github.com/loro-dev/columnar/blob/06663cfc569c6c770b28688f015f8a87fc04e156/LICENSE)
  comes from the archive's recorded source revision.

The original resolution triggered RUSTSEC-2023-0089 and
RUSTSEC-2026-0574 through RUSTSEC-2026-0582. Review these path
dependencies manually on upgrades. Remove each patch when upstream
supports the corrected dependency graph and the workspace tests and
`cargo audit --deny warnings` pass.
