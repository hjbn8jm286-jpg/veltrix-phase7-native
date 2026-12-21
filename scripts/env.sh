#!/usr/bin/env bash
# Resolve QEMU + EDK2 without requiring system Homebrew.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export VELTRIX_NATIVE_ROOT="$ROOT"

QEMU_CANDIDATES=(
  "$HOME/Veltrix-Native-tools/cellar/qemu/11.1.3/bin/qemu-system-aarch64"
  "$HOME/Veltrix-Native-tools/opt/qemu/bin/qemu-system-aarch64"
  "$HOME/Veltrix-Native-tools/extract/qemu"/*/bin/qemu-system-aarch64
  "$HOME/hc/qemu"/*/bin/qemu-system-aarch64
  "$(command -v qemu-system-aarch64 || true)"
)
EFI_CANDIDATES=(
  "$ROOT/third_party/edk2-aarch64-code.fd"
  "$HOME/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-aarch64-code.fd"
  "$HOME/Veltrix-Native-tools/extract/qemu"/*/share/qemu/edk2-aarch64-code.fd
  /Applications/UTM.app/Contents/Resources/qemu/edk2-aarch64-code.fd
)
VARS_CANDIDATES=(
  "$ROOT/third_party/edk2-arm-vars.fd"
  "$HOME/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-arm-vars.fd"
  "$HOME/Veltrix-Native-tools/extract/qemu"/*/share/qemu/edk2-arm-vars.fd
  /Applications/UTM.app/Contents/Resources/qemu/edk2-arm-vars.fd
)

resolve_first() {
  local p
  for p in "$@"; do
    # Globs were already expanded when the candidate arrays were built.
    if [[ -f "$p" ]]; then
      printf '%s\n' "$p"
      return 0
    fi
  done
  return 1
}

export VELTRIX_QEMU
VELTRIX_QEMU="$(resolve_first "${QEMU_CANDIDATES[@]}")" || {
  echo "ERROR: qemu-system-aarch64 not found. See docs/toolchain.md." >&2
  exit 1
}
export VELTRIX_EFI
VELTRIX_EFI="$(resolve_first "${EFI_CANDIDATES[@]}")" || {
  echo "ERROR: edk2-aarch64-code.fd not found" >&2
  exit 1
}
export VELTRIX_EFI_VARS
VELTRIX_EFI_VARS="$(resolve_first "${VARS_CANDIDATES[@]}")" || {
  echo "ERROR: edk2-arm-vars.fd not found" >&2
  exit 1
}

echo "QEMU=$VELTRIX_QEMU"
echo "EFI=$VELTRIX_EFI"
echo "VARS=$VELTRIX_EFI_VARS"
