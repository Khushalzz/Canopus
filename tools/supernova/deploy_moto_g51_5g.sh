#!/usr/bin/env bash
set -euo pipefail
BIN="${1:?usage: deploy_moto_g51_5g.sh <arm64_binary> <dxvk_arm64_dir>}"
DXVK_DIR="${2:?usage: deploy_moto_g51_5g.sh <arm64_binary> <dxvk_arm64_dir>}"
adb shell "mkdir -p /data/local/tmp/canopus"
adb push "$BIN" /data/local/tmp/canopus/d3d11_sample_arm64
adb push "$DXVK_DIR/libdxvk_d3d11.so" /data/local/tmp/canopus/libdxvk_d3d11.so
adb push "$DXVK_DIR/libdxvk_dxgi.so" /data/local/tmp/canopus/libdxvk_dxgi.so
adb shell "chmod +x /data/local/tmp/canopus/d3d11_sample_arm64"
adb shell "CANOPUS_DXVK_D3D11_SO=/data/local/tmp/canopus/libdxvk_d3d11.so CANOPUS_DXVK_DXGI_SO=/data/local/tmp/canopus/libdxvk_dxgi.so CANOPUS_D3D11_TRACE_LOG=/data/local/tmp/canopus/trace.jsonl /data/local/tmp/canopus/d3d11_sample_arm64"
adb pull /data/local/tmp/canopus/trace.jsonl ./moto_g51_5g_trace.jsonl
grep -q "dxvk_native_vulkan" ./moto_g51_5g_trace.jsonl && echo "Moto G51 5G Adreno 619 DXVK Native Vulkan verified"
