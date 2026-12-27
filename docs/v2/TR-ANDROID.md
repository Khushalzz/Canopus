# sbase tr — native Android demonstration

The application is MIT-licensed sbase tr, pinned at upstream revision `52f075d1fbaea818ae220cf90f800cde38d7fe44`. See the [provenance](../../evidence/v2/sprint4/apps/tr-provenance.json), [license](../../evidence/v2/sprint4/apps/tr/LICENSE-sbase.txt), and [physical run receipt](../../evidence/v2/sprint4/apps/tr-android-receipt.json).

The original static x86-64 input was compiled using Zig with `-target x86_64-linux-musl -static -fno-pie -no-pie -O2`. Exact original build dependencies and the complete source build command must be retained in the release kit; the provenance file pins the upstream source and hashes but does not itself provide a downloadable binary. A different build may produce a different executable and is not automatically covered by this receipt.

## Translate

Use the [checkout setup](../../README.md#quick-start). With the matching x86 input and NDK available:

```sh
sha256sum tr-x86
chimera compile tr-x86 --target aarch64-linux-android --output tr-arm64-android --dynamic-calls --allow-unsupported-traps
sha256sum tr-arm64-android
```

Recorded x86 hash: `439140a9c524665307500708f5ec907075882c843d1e068a4d950567c7b4592b`.

Recorded Android hash: `6ccc8549fac3e0c5855c5d694223bf69b65c1027880237baf4f1b3432a4c5e13`.

## Physical Android via Termux

Copy the verified translated executable to Downloads, then to Termux private storage (shared storage is commonly non-executable).

```sh
termux-setup-storage
mkdir -p "$HOME/chimera-demo"
cd "$HOME/chimera-demo"
cp ~/storage/downloads/tr-arm64-android .
sha256sum tr-arm64-android
chmod 700 tr-arm64-android
printf 'hello world\n' | ./tr-arm64-android a-z A-Z
echo "exit=$?"
```

The expected output is HELLO WORLD followed by a newline, exit 0. The recorded physical verification used ADB, not Termux; the Termux steps are instructions for repeating the test, not a separate recorded result.

## Boundaries

Unsupported paths trap explicitly with status 124. The translation is not strict x87-complete and does not claim general libc or Windows compatibility. QEMU is only the independent host execution oracle. The 34/34 hardware receipt records matching artifact hashes and expected/actual output; do not claim a different artifact passed without verification.
