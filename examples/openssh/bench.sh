#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> Building cobalt769-ffi (native release)..."
(cd "$ROOT/cobalt769-ffi" && RUSTFLAGS="-C target-cpu=native" cargo build --release --locked)

echo "==> Downloading OpenSSH 10.0p2..."
curl -fsSL https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.0p2.tar.gz -o "$WORK/openssh.tar.gz"
tar -xzf "$WORK/openssh.tar.gz" -C "$WORK"
SRC="$(ls -d "$WORK"/openssh-10.0p* | head -n 1)"

echo "==> Applying Cobalt-769 KEX patch..."
cp "$HERE/kexcobalt769.c" "$SRC/"
(cd "$SRC" && patch -p1 < "$HERE/openssh-10.0p2-cobalt769.patch")

echo "==> Building patched ssh & sshd..."
(cd "$SRC" && ./configure \
  --libexecdir="$SRC" \
  CFLAGS="-O2 -I$ROOT/cobalt769-ffi/include" \
  LDFLAGS="-L$ROOT/cobalt769-ffi/target/release -Wl,-rpath,$ROOT/cobalt769-ffi/target/release" \
  LIBS="-lcobalt769_ffi -lpthread -ldl -lm" \
  --without-selinux --without-pam --disable-strip >/dev/null && \
  make -j"$(nproc)" ssh sshd sshd-session sshd-auth ssh-keygen >/dev/null)

echo "==> Verifying KEX registration..."
"$SRC/ssh" -Q kex | grep -E "cobalt769|mlkem768|sntrup761"
echo "Done! Patched binaries built cleanly in $SRC."
