#!/usr/bin/env bash
# Install, update or remove hushproxy on this machine, from a pinned commit. Idempotent.
#
# Run as root, the code read from git as the checkout's owner (agents may write the working tree; a
# commit id pins what root runs):
#   sudo bash -c "$(git -C CHECKOUT show SHA:deploy/install.sh)" hushproxy install \
#     --checkout CHECKOUT --commit SHA --operator USER [--dry-run]
#   sudo bash -c "$(git -C CHECKOUT show SHA:deploy/install.sh)" hushproxy uninstall --operator USER [--dry-run]
#
# It installs, root-owned:
#   /opt/hushproxy/venv                       the package and its hash-pinned dependencies (wheels only)
#   /opt/hushproxy/COMMIT                     what is installed
#   /etc/hushproxy/exclude                    fingerprints of keyring values that are no secrets
#   /etc/hushproxy/hosts                      providers to check besides the built-in ones
#   /etc/hushproxy/sources                    where the secrets come from: keyring, openbao
#   /etc/hushproxy/report-only                while it exists, nothing is changed, only logged
#   /etc/systemd/system/hushproxy.service     the proxy, as system user hushproxy, on 127.0.0.1:18900
#   /etc/systemd/system/hushproxy-matcher.service  the holder of the secrets: another user, no network
#   /etc/systemd/user/hushproxy-loader.service  the loader, in the operator's session
#   /usr/local/bin/hushproxy                  the command line
# A first install is report-only. No agent goes through the proxy until its environment says so
# (`hushproxy env`). uninstall removes all of it, the logs and the certificate key included.
set -Eeuo pipefail
umask 022 # what is installed is for every user to read, whatever root's umask is
trap 'echo "hushproxy-install: failed at line $LINENO: $BASH_COMMAND" >&2' ERR

die() { echo "hushproxy-install: $*" >&2; exit 1; }
[ "${1:-}" = install ] || [ "${1:-}" = uninstall ] || die "first argument: install or uninstall"
ACTION=$1; shift
CHECKOUT="" COMMIT="" OP="" DRY=0
while [ $# -gt 0 ]; do
  case $1 in
    --checkout | --commit | --operator) [ $# -ge 2 ] && [ -n "$2" ] || die "$1 takes a value" ;;
  esac
  case $1 in
    --checkout) CHECKOUT=$2; shift 2 ;;
    --commit) COMMIT=$2; shift 2 ;;
    --operator) OP=$2; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    *) die "unknown argument $1" ;;
  esac
done
act() {
  echo "+ $*"
  [ "$DRY" = 1 ] || "$@"
}
[ "$(id -u)" -eq 0 ] || die "run as root"
[ -n "$OP" ] && [ "$OP" != root ] || die "--operator USER is required, and is not root"
OP_UID=$(id -u "$OP")
PYTHON=/usr/bin/python3.14
UNIT=/etc/systemd/system/hushproxy.service
MATCHER_UNIT=/etc/systemd/system/hushproxy-matcher.service
USER_UNIT=/etc/systemd/user/hushproxy-loader.service

if [ "$ACTION" = uninstall ]; then
  if [ -e "$USER_UNIT" ]; then act systemctl --user -M "$OP@" disable --now hushproxy-loader.service; fi
  if [ -e "$UNIT" ]; then act systemctl disable --now hushproxy.service; fi
  if [ -e "$MATCHER_UNIT" ]; then act systemctl disable --now hushproxy-matcher.service; fi
  act rm -f -- "$UNIT" "$MATCHER_UNIT" "$USER_UNIT" /usr/local/bin/hushproxy
  act rm -rf -- /opt/hushproxy /etc/hushproxy /var/lib/hushproxy /var/log/hushproxy /run/hushproxy \
    /var/lib/hushproxy-matcher /run/hushproxy-matcher
  act systemctl daemon-reload
  for name in hushproxy hushproxy-matcher; do
    if id "$name" >/dev/null 2>&1; then act userdel "$name"; fi
  done
  echo "removed. Agents whose environment still names the proxy cannot connect: undo that too."
  exit 0
fi

[ -n "$CHECKOUT" ] && [ -n "$COMMIT" ] || die "--checkout and --commit are required"
[ -x "$PYTHON" ] || die "$PYTHON is not installed"
"$PYTHON" -c 'import ensurepip' || die "python3.14-venv is not installed"
SHA=$(runuser -u "$OP" -- git -C "$CHECKOUT" rev-parse --verify "$COMMIT^{commit}")
echo "commit $SHA"
TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
runuser -u "$OP" -- git -C "$CHECKOUT" archive "$SHA" hushproxy deploy | tar -x --no-same-owner -C "$TMP"
[ -e "$TMP/deploy/requirements.lock" ] || die "$SHA has no deploy/requirements.lock"

for name in hushproxy hushproxy-matcher; do
  if ! id "$name" >/dev/null 2>&1; then
    act useradd --system --user-group --home-dir "/var/lib/$name" --no-create-home --shell /usr/sbin/nologin "$name"
  fi
done

# the new environment is complete before it replaces the old one
act install -d -o root -g root -m 0755 /opt/hushproxy /etc/hushproxy
act rm -rf -- /opt/hushproxy/venv.new /opt/hushproxy/venv.old
act "$PYTHON" -I -m venv /opt/hushproxy/venv.new
act /opt/hushproxy/venv.new/bin/python -I -m pip install --quiet --disable-pip-version-check --no-cache-dir \
  --require-hashes --only-binary :all: --no-deps -r "$TMP/deploy/requirements.lock"
act cp -r --no-preserve=mode "$TMP/hushproxy" /opt/hushproxy/venv.new/lib/python3.14/site-packages/hushproxy
# scripts name their interpreter by its absolute path
act sed -i '1s#/opt/hushproxy/venv.new/#/opt/hushproxy/venv/#' /opt/hushproxy/venv.new/bin/mitmdump
act /opt/hushproxy/venv.new/bin/python -I -m hushproxy hosts
if [ -d /opt/hushproxy/venv ]; then act mv /opt/hushproxy/venv /opt/hushproxy/venv.old; else act touch /etc/hushproxy/report-only; fi
act mv /opt/hushproxy/venv.new /opt/hushproxy/venv
act rm -rf -- /opt/hushproxy/venv.old
act touch /etc/hushproxy/exclude /etc/hushproxy/hosts /etc/hushproxy/sources
act chmod 0644 /etc/hushproxy/exclude /etc/hushproxy/hosts /etc/hushproxy/sources # the operator may have written them under a stricter umask
if [ ! -s /etc/hushproxy/exclude ]; then act install -m 0644 "$TMP/deploy/exclude" /etc/hushproxy/exclude; fi

if [ ! -s /etc/hushproxy/sources ]; then act install -m 0644 "$TMP/deploy/sources" /etc/hushproxy/sources; fi
# until 2026-12-28 the proxy held the secrets and this key itself
act rm -f -- /var/lib/hushproxy/marker.key

PROXY_UID=$(id -u hushproxy 2>/dev/null || echo "none yet")
sed -e "s/@OPERATOR_UID@/$OP_UID/" -e "s/@PROXY_UID@/$PROXY_UID/" "$TMP/deploy/hushproxy-matcher.service" > "$TMP/matcher.service"
sed "s/@OPERATOR_UID@/$OP_UID/" "$TMP/deploy/hushproxy-loader.service" > "$TMP/hushproxy-loader.service"
printf '#!/bin/sh\nexec /opt/hushproxy/venv/bin/python -I -m hushproxy "$@"\n' > "$TMP/hushproxy.sh"
echo "$SHA" > "$TMP/COMMIT"
act install -m 0644 "$TMP/deploy/hushproxy.service" "$UNIT"
act install -m 0644 "$TMP/matcher.service" "$MATCHER_UNIT"
act install -m 0644 "$TMP/hushproxy-loader.service" "$USER_UNIT"
act install -m 0755 "$TMP/hushproxy.sh" /usr/local/bin/hushproxy
act install -m 0644 "$TMP/COMMIT" /opt/hushproxy/COMMIT
act systemctl daemon-reload
act systemctl enable hushproxy.service hushproxy-matcher.service
act systemctl restart hushproxy-matcher.service hushproxy.service
act systemctl --user -M "$OP@" daemon-reload
act systemctl --user -M "$OP@" enable hushproxy-loader.service
act systemctl --user -M "$OP@" restart hushproxy-loader.service
[ "$DRY" = 0 ] || exit 0

for _ in $(seq 30); do
  # only the operator may ask
  if runuser -u "$OP" -- /usr/local/bin/hushproxy status > "$TMP/status" 2>&1; then
    cat "$TMP/status"
    exit 0
  fi
  sleep 1
done
cat "$TMP/status"
die "the matcher has not all secrets after 30 s: journalctl -u hushproxy-matcher; journalctl --user -u hushproxy-loader"
