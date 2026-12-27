# Branch consolidation inventory

Reviewed at integration commit `ac61351ad7a84d004fd2201eec728eaa18acc550` and audited on `develop/v2`:

- **63 merged branches** ([merged-branches.tsv](merged-branches.tsv)): all commits reachable from `develop/v2`.
- **32 pre-consolidation unmerged branches** ([archived-branches.tsv](archived-branches.tsv)): audited file-by-file and hunk-by-hunk against `develop/v2`:
  - **16 branches** had 100% byte-identical files already present in `v2/lifter/`.
  - **14 branches** had their implementations and tests superseded/evolved inside `v2/lifter/` or `README.md`.
  - **2 branches** (`ci/codemagic-macos`, `ci/release-v1.7.0-assets`) were v1.7.0 macOS wheel release artifacts superseded by `.github/workflows/rust.yml`.
- **2 local-only WSL branches** with unpushed work (`sprint4/android` `3812705` and `sprint4/tr` `580da9f`) were recovered and verified in `develop/v2` commit `84109ac` (`sprint/a` and `sprint/b` were already cherry-picked prior to `ac61351`).

## Verified Git bundle archive

All 32 audited remote heads plus the 4 WSL local branches (`36` refs total) are archived in durable storage outside `/tmp` and verified via `git bundle verify` and full bare-clone ref restoration:

- **Bundle path:** `/home/etamania/chimera-archives/chimera-unmerged-branches-20261227.bundle`
- **SHA-256:** `ba47af35a68602798a412a9acfad38d469bd0b90c8e6e795a8899c92996d19e0`
- **Manifest:** [archived-branches.tsv](archived-branches.tsv)

Restore any archived branch with:

```bash
git bundle verify /home/etamania/chimera-archives/chimera-unmerged-branches-20261227.bundle
git fetch /home/etamania/chimera-archives/chimera-unmerged-branches-20261227.bundle 'refs/heads/*:refs/remotes/archived/*'
```

## Retired branch count

- **Before cleanup:** `97` remote branches (`main`, `develop/v2`, `63` merged, `32` audited unmerged).
- **After cleanup:** `2` remote branches (`main` at v1.7.0, `develop/v2` for active 2.x development).

## Audited unmerged branch manifest (archived)

| Branch | Original head | Audit disposition |
|---|---|---|
| `ci/codemagic-macos` | `37d52ccafa858800911243ffff6c79909fdc8928` | Superseded v1.7.0 macOS CI (`rust.yml` covers `macos-15`); archived in bundle |
| `ci/release-v1.7.0-assets` | `057e0695e30228aeaf515cb076a0e5d3da9d1c06` | Obsolete v1.7.0 wheel staging; archived in bundle |
| `docs/current-demo-handoff` | `7278180e544254ff79d3eb85acf4d94bda92911d` | Superseded by `develop/v2` `README.md` / `docs/`; archived in bundle |
| `docs/overnight-wave17-report` | `7e75eda12afc12eb4bce1418f59acdc6d0860679` | Exact file in `v2/lifter/docs/overnight-wave17-report.md`; archived in bundle |
| `feat/exact-stack-qword-reload` | `ca3a97d92769274711eceef1ffbdc5be96404cde` | Integrated & evolved in `v2/lifter/`; archived in bundle |
| `feat/gated-owned-pxor` | `3411c411e0372fa9706f5869b80159c82094cf27` | Integrated & evolved in `v2/lifter/`; archived in bundle |
| `feat/owned-stack-alias-regression` | `2215ba06b61cd56e47ba4caefdc7d0fce9bd20ca` | Exact files in `v2/lifter/`; archived in bundle |
| `feat/owned-stack-facts-regression` | `150285f76a6bc71e7d1722fa66e8a9bba2416fab` | Exact files in `v2/lifter/`; archived in bundle |
| `feat/owned-tls-probe-report` | `3c7232e26929f762b90e2fe4896d946824fce9e6` | Exact files in `v2/lifter/`; archived in bundle |
| `feat/region-cache-audit` | `30f15873bac3245ef788b09bc87463028ec7f689` | Exact file in `v2/lifter/`; archived in bundle |
| `feat/static-tls-loader` | `246002d5794ad108f0f1844a45c2e3d05a023f6a` | Integrated & evolved in `v2/lifter/` and `tools/v2/`; archived in bundle |
| `feat/verifier-fault-order` | `0586289c0fdd51425d5d222414075e58b104b4b7` | Exact file in `v2/lifter/`; archived in bundle |
| `feat/virtual-mmap-disjoint` | `b86578be5ef26db66a0e604d0a1948fa107c95da` | Integrated & evolved in `v2/lifter/`; archived in bundle |
| `feat/x86-bounded-stack-alias` | `f97cd62c64b404bb66ea485ba47d8999956d585e` | Integrated & evolved in `v2/lifter/`; archived in bundle |
| `feat/x86-singleton-target` | `17abfc2a3a561aab68fff5b7f46adf382b1d08b9` | Integrated & evolved in `v2/lifter/`; archived in bundle |
| `feat/x86-stack-facts` | `866ed0e01bd1c0333ff6cb703fc02e40249c9959` | Integrated & evolved in `v2/lifter/`; archived in bundle |
| `fix/runtime-output-cap-diagnostic` | `721d1589ba7e1ca7c00958c0ae70860d96cda89e` | Integrated & evolved in `v2/lifter/`; archived in bundle |
| `sprint/bytesort-candidate` | `fbde5898c5f255eb36bc623b92ae57d698d76155` | Exact files in `v2/lifter/`; archived in bundle |
| `sprint/cobs-roundtrip` | `4120aa2d8b9f276c4b68cd61d18d1d45cacecd27` | Examples/tests exact in `v2/lifter/`; archived in bundle |
| `sprint/csvstat-candidate` | `db1288e059ca6b9b6049c053bb70cf600c1501ce` | Exact files in `v2/lifter/`; archived in bundle |
| `sprint/libc-string-probe` | `8c6fcbe041a9cc973fd9c3cc84107e3d9111898c` | Exact files in `v2/lifter/`; archived in bundle |
| `sprint/minilibc-owned` | `13103de0aa0a9be3fa3c2bf3e04cf52110d9470a` | Code exact & README evolved in `v2/lifter/`; archived in bundle |
| `sprint/qoi-roundtrip` | `12c50efd1bcf7deb3a28f6e4dc8b2da8cc0c31c4` | Examples/tests exact in `v2/lifter/`; archived in bundle |
| `sprint/simd-pand-por` | `0d451aa3391a79817fb7e1c929cff5a1c7664b2e` | Integrated & evolved in `v2/lifter/`; archived in bundle |
| `sprint/simd-xorps` | `a7ec0d45b221887cef0c31edf620311362bf98b2` | Integrated & evolved in `v2/lifter/`; archived in bundle |
| `sprint/stack-alignment-exact` | `f096422f81a853b083869b7d9be951c5c320a7cf` | Integrated & evolved in `v2/lifter/`; archived in bundle |
| `test/aot-permission-parity` | `4665be1512807a58aa067cced194f72649bf128f` | Exact file in `v2/lifter/`; archived in bundle |
| `test/mmap-positive-native-parity` | `373da0b2ab565a27fcab98304b543ece80e215d1` | Exact file in `v2/lifter/`; archived in bundle |
| `test/owned-arena-conformance` | `62334c1e19aae1edda76cc27630ac1ff7c11547d` | Exact file in `v2/lifter/`; archived in bundle |
| `test/scalar-boundary-oracle` | `309d90e82d8843eaad97106f0c11ac01915b8f32` | Exact file in `v2/lifter/`; archived in bundle |
| `test/virtumera-bundle-integrity` | `2ea1b4268029af8e488432a52a13dff74cae4d0c` | Exact files in `v2/lifter/`; archived in bundle |
| `test/x86-unary-flags` | `2c449263d7012e2d3dec2d4b2b64006b9906abdf` | Exact file in `v2/lifter/` (fixed import compatibility); archived in bundle |
