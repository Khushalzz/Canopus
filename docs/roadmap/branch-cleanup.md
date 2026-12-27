# Branch consolidation inventory

Reviewed at the time of integration commit `ac61351ad7a84d004fd2201eec728eaa18acc550`. All 63 retire candidates were reachable from that merge commit, and no open pull requests were found. The old branches are not required for recovery because their commits are reachable through `develop/v2`. The 32 other heads below have history not proven reachable; preserve them pending separate review.

The script checks current ancestry, exact branch tips, and (when applying) open pull requests. It uses a per-ref lease, never touches `main` or `develop/v2`, and leaves server protection rules in force.

```bash
git fetch origin
git switch develop/v2 || git switch --track origin/develop/v2
git pull --ff-only
bash scripts/cleanup-merged-branches.sh          # dry run
bash scripts/cleanup-merged-branches.sh --apply  # authenticated git/gh; delete only reviewed refs
```

## Preserve pending audit

| Branch | Original head |
|---|---|
| `ci/codemagic-macos` | `37d52ccafa858800911243ffff6c79909fdc8928` |
| `ci/release-v1.7.0-assets` | `057e0695e30228aeaf515cb076a0e5d3da9d1c06` |
| `docs/current-demo-handoff` | `7278180e544254ff79d3eb85acf4d94bda92911d` |
| `docs/overnight-wave17-report` | `7e75eda12afc12eb4bce1418f59acdc6d0860679` |
| `feat/exact-stack-qword-reload` | `ca3a97d92769274711eceef1ffbdc5be96404cde` |
| `feat/gated-owned-pxor` | `3411c411e0372fa9706f5869b80159c82094cf27` |
| `feat/owned-stack-alias-regression` | `2215ba06b61cd56e47ba4caefdc7d0fce9bd20ca` |
| `feat/owned-stack-facts-regression` | `150285f76a6bc71e7d1722fa66e8a9bba2416fab` |
| `feat/owned-tls-probe-report` | `3c7232e26929f762b90e2fe4896d946824fce9e6` |
| `feat/region-cache-audit` | `30f15873bac3245ef788b09bc87463028ec7f689` |
| `feat/static-tls-loader` | `246002d5794ad108f0f1844a45c2e3d05a023f6a` |
| `feat/verifier-fault-order` | `0586289c0fdd51425d5d222414075e58b104b4b7` |
| `feat/virtual-mmap-disjoint` | `b86578be5ef26db66a0e604d0a1948fa107c95da` |
| `feat/x86-bounded-stack-alias` | `f97cd62c64b404bb66ea485ba47d8999956d585e` |
| `feat/x86-singleton-target` | `17abfc2a3a561aab68fff5b7f46adf382b1d08b9` |
| `feat/x86-stack-facts` | `866ed0e01bd1c0333ff6cb703fc02e40249c9959` |
| `fix/runtime-output-cap-diagnostic` | `721d1589ba7e1ca7c00958c0ae70860d96cda89e` |
| `sprint/bytesort-candidate` | `fbde5898c5f255eb36bc623b92ae57d698d76155` |
| `sprint/cobs-roundtrip` | `4120aa2d8b9f276c4b68cd61d18d1d45cacecd27` |
| `sprint/csvstat-candidate` | `db1288e059ca6b9b6049c053bb70cf600c1501ce` |
| `sprint/libc-string-probe` | `8c6fcbe041a9cc973fd9c3cc84107e3d9111898c` |
| `sprint/minilibc-owned` | `13103de0aa0a9be3fa3c2bf3e04cf52110d9470a` |
| `sprint/qoi-roundtrip` | `12c50efd1bcf7deb3a28f6e4dc8b2da8cc0c31c4` |
| `sprint/simd-pand-por` | `0d451aa3391a79817fb7e1c929cff5a1c7664b2e` |
| `sprint/simd-xorps` | `a7ec0d45b221887cef0c31edf620311362bf98b2` |
| `sprint/stack-alignment-exact` | `f096422f81a853b083869b7d9be951c5c320a7cf` |
| `test/aot-permission-parity` | `4665be1512807a58aa067cced194f72649bf128f` |
| `test/mmap-positive-native-parity` | `373da0b2ab565a27fcab98304b543ece80e215d1` |
| `test/owned-arena-conformance` | `62334c1e19aae1edda76cc27630ac1ff7c11547d` |
| `test/scalar-boundary-oracle` | `309d90e82d8843eaad97106f0c11ac01915b8f32` |
| `test/virtumera-bundle-integrity` | `2ea1b4268029af8e488432a52a13dff74cae4d0c` |
| `test/x86-unary-flags` | `2c449263d7012e2d3dec2d4b2b64006b9906abdf` |

## Retire candidates

See [merged-branches.tsv](merged-branches.tsv) for the exact reviewed names and hashes. No branch deletions are performed by this commit.
