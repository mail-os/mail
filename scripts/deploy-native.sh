#!/usr/bin/env bash
# Build the mail server natively on a Linux host and hot-swap it in place.
#
# Why native (not cross-compile from macOS): cross-compiling the linux target
# from a Mac links host (Darwin) libc symbols into the binary. Building ON the
# linux box avoids that entirely. The `-Dtarget=x86_64-linux-gnu` flag is still
# passed so the build uses the *vendored* sqlite3.c (no system libsqlite3-dev
# needed) - on a linux host that's a same-OS "cross" and links cleanly.
#
# Usage:  scripts/deploy-native.sh root@HOST
# Safe:   backs up the current binary and auto-rolls-back if the service fails.
set -euo pipefail

TARGET="${1:?usage: deploy-native.sh root@HOST}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The toolchain is pinned in pantry.jsonc; pantry spells the build metadata
# separator as `_`, ziglang.org as `+`. Read the pin rather than hardcoding it
# so the host never builds with a toolchain the repo has moved off.
ZIG_VER="${ZIG_VERSION:-$(sed -n 's/.*"ziglang.org"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$REPO_ROOT/pantry.jsonc" | head -1 | tr '_' '+')}"
: "${ZIG_VER:?could not read the ziglang.org pin from pantry.jsonc}"
if [[ ! "$ZIG_VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9._-]+)?$ ]] || [[ "$ZIG_VER" == *..* ]]; then
  echo "invalid ZIG_VER: $ZIG_VER" >&2
  exit 1
fi
ZIG_SHA256="${ZIG_SHA256:-}"
if [ -n "$ZIG_SHA256" ] && [[ ! "$ZIG_SHA256" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "invalid ZIG_SHA256: must be 64 hex characters" >&2
  exit 1
fi
MAIL_HOST="${MAIL_HOST:-}"
if [ -n "$MAIL_HOST" ] && [[ ! "$MAIL_HOST" =~ ^[A-Za-z0-9.-]+$ ]]; then
  echo "invalid MAIL_HOST: $MAIL_HOST" >&2
  exit 1
fi
# Tagged releases live under /download/<ver>/, nightlies under /builds/.
case "$ZIG_VER" in
  *-dev*) ZIG_URL="https://ziglang.org/builds/zig-x86_64-linux-${ZIG_VER}.tar.xz" ;;
  *)      ZIG_URL="https://ziglang.org/download/${ZIG_VER}/zig-x86_64-linux-${ZIG_VER}.tar.xz" ;;
esac
REMOTE_DIR=/root/mailbuild

echo "==> compiling STX webmail assets"
(cd "$REPO_ROOT/packages/webmail" && bun run build)

cd "$REPO_ROOT"

echo "==> shipping source to $TARGET:$REMOTE_DIR"
# Retain the compiler cache outside the source snapshot so repeated releases
# do not rebuild the unchanged SQLite and TLS dependencies.
ssh "$TARGET" "if [ -d $REMOTE_DIR/packages/zig/.zig-cache ] && [ ! -d /root/mail-build-cache ]; then mv $REMOTE_DIR/packages/zig/.zig-cache /root/mail-build-cache; fi; rm -rf $REMOTE_DIR && mkdir -p $REMOTE_DIR"
tar --no-xattrs -czf - --exclude='.zig-cache' --exclude='zig-out' --exclude='*.log' \
  packages/zig pantry.jsonc pantry.lock scripts/cleanup-clamav-downloads.sh \
  scripts/setup-clamav-cleanup.sh scripts/mail-health.py scripts/mail-health-watch.py scripts/mail-sync-health.py \
  scripts/setup-mail-health.sh scripts/test-mail-tls.py | ssh "$TARGET" "tar xzf - -C $REMOTE_DIR"

echo "==> building on host (zig $ZIG_VER, native linux)"
ssh "$TARGET" "ZIG_VER=$(printf '%q' "$ZIG_VER") ZIG_URL=$(printf '%q' "$ZIG_URL") ZIG_SHA256=$(printf '%q' "$ZIG_SHA256") REMOTE_DIR=$(printf '%q' "$REMOTE_DIR") bash -s" <<'REMOTE'
set -euo pipefail
# Keyed by version and kept OUTSIDE $REMOTE_DIR (which is wiped every deploy),
# so the toolchain survives across deploys but a pin bump still refetches.
ZIGDIST="/root/zigdist-${ZIG_VER}"
if [ ! -x "$ZIGDIST/zig" ]; then
  expected_sha="$ZIG_SHA256"
  if [ -z "$expected_sha" ]; then
    expected_sha="$(curl -fsSL https://ziglang.org/download/index.json | python3 -c '
import json, sys
ver = sys.argv[1]
idx = json.load(sys.stdin)
entry = idx.get(ver)
if not entry and idx.get("master", {}).get("version") == ver:
    entry = idx["master"]
shasum = (entry or {}).get("x86_64-linux", {}).get("shasum", "")
if len(shasum) == 64:
    print(shasum)
' "$ZIG_VER")"
  fi
  if [ -z "$expected_sha" ]; then
    echo "could not resolve SHA-256 checksum for zig $ZIG_VER; set ZIG_SHA256 explicitly" >&2
    exit 1
  fi
  tmp_tar="$(mktemp /root/zig.tar.xz.XXXXXX)"
  tmp_dir="$(mktemp -d /root/zigdist.XXXXXX)"
  trap 'rm -rf "$tmp_tar" "$tmp_dir"' EXIT
  curl -fsSL "$ZIG_URL" -o "$tmp_tar"
  echo "${expected_sha}  ${tmp_tar}" | sha256sum -c -
  tar xJf "$tmp_tar" -C "$tmp_dir" --strip-components=1
  rm -rf "$ZIGDIST"
  mv "$tmp_dir" "$ZIGDIST"
  rm -f "$tmp_tar"
  trap - EXIT
fi
cd "$REMOTE_DIR/packages/zig"
"$ZIGDIST/zig" build --cache-dir /root/mail-build-cache -Dtarget=x86_64-linux-gnu -Doptimize=ReleaseSafe
test -x zig-out/bin/mail
CC="$ZIGDIST/zig cc" python3 "$REMOTE_DIR/scripts/test-mail-tls.py" zig-out/bin/mail
REMOTE

echo "==> hot-swapping /opt/mail/mail-server (with backup + auto-rollback)"
ssh "$TARGET" "REMOTE_DIR=$(printf '%q' "$REMOTE_DIR") MAIL_HOST=$(printf '%q' "$MAIL_HOST") bash -s" <<'REMOTE'
set -euo pipefail
BK=/opt/mail/mail-server.bak-$(date +%s)
exec 9>/run/mail-health-check.lock
flock 9
cp -a /opt/mail/mail-server "$BK"
rollback() {
  code=$?
  trap - EXIT
  if [ "$code" != 0 ]; then
    restore=$(mktemp /opt/mail/.mail-rollback.XXXXXX)
    cp -a "$BK" "$restore"
    mv -f "$restore" /opt/mail/mail-server
    systemctl restart mail
  fi
  exit "$code"
}
trap rollback EXIT
systemctl stop mail.service
install -o mail-server -g mail-server -m 755 "$REMOTE_DIR/packages/zig/zig-out/bin/mail" /opt/mail/mail-server
systemctl start mail.service
sleep 5
health_host="$MAIL_HOST"
if [ -z "$health_host" ] && [ -r /etc/mail/mail.env ]; then
  health_host="$(sed -n 's/^[[:space:]]*SMTP_HOSTNAME[[:space:]]*=[[:space:]]*//p' /etc/mail/mail.env | head -1 | tr -d "\"' \r")"
fi
health_host="${health_host:-mail.stacksjs.com}"
if ! systemctl is-active --quiet mail.service || ! python3 "$REMOTE_DIR/scripts/mail-health.py" --host "$health_host" --connect-host 127.0.0.1; then
  echo "service failed - rolling back"
  exit 1
fi
trap - EXIT
echo "deployed; service active; backup at $BK"
REMOTE
echo "==> done"

ssh "$TARGET" "bash $REMOTE_DIR/scripts/setup-clamav-cleanup.sh"
bun "$REPO_ROOT/scripts/deploy-webmail.ts" "$TARGET"

ssh "$TARGET" "sh $REMOTE_DIR/scripts/setup-mail-health.sh $REMOTE_DIR/scripts/mail-health.py && systemctl start mail-health.service"
if [ -n "$MAIL_HOST" ]; then
  python3 "$REPO_ROOT/scripts/mail-health.py" --host "$MAIL_HOST" --connect-host "${TARGET#*@}"
else
  python3 "$REPO_ROOT/scripts/mail-health.py" --connect-host "${TARGET#*@}"
fi
