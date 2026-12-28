#!/usr/bin/env bash
# Try deploy/install.sh as root in a throwaway container, with a strict umask and systemd and git faked.
# On the host: tests/container/run.sh. Prints "ok", or what is wrong.
set -Eeuo pipefail
if [ "${1:-}" != inside ]; then
  root=$(cd "$(dirname "$0")/../.." && pwd)
  dir=$(mktemp -d)
  trap 'rm -rf -- "$dir"' EXIT
  tar -c -C "$root" --exclude=__pycache__ hushproxy deploy > "$dir/src.tar"
  cp "$root/deploy/install.sh" "$dir/install.sh"
  cp "$0" "$dir/run.sh"
  chmod -R a+rX "$dir"
  docker run --rm -v "$dir:/in:ro" python:3.14-slim bash /in/run.sh inside
  exit 0
fi

umask 027
fail() { echo "FAILED: $*" >&2; exit 1; }
ln -s "$(command -v python3.14)" /usr/bin/python3.14
useradd -m -u 1500 op
printf '#!/bin/sh\n' > /usr/local/sbin/systemctl
printf '#!/bin/sh\ncase "$*" in *rev-parse*) echo 0123;; *archive*) cat /in/src.tar;; esac\n' > /usr/local/bin/git
chmod 755 /usr/local/sbin/systemctl /usr/local/bin/git
sed 's/seq 30/seq 1/' /in/install.sh > /tmp/install.sh
# the operator may prepare the exclusions first
mkdir -p /etc/hushproxy
echo ed31b24c0000 > /etc/hushproxy/exclude
install=(bash /tmp/install.sh install --checkout /x --commit c --operator op)

"${install[@]}" --dry-run > /dev/null
[ ! -e /opt/hushproxy ] || fail "the dry run wrote files"
code=0
"${install[@]}" > /tmp/first 2>&1 || code=$?
grep -q "not all secrets after" /tmp/first || { cat /tmp/first; fail "first install, exit $code"; }

install -d -o hushproxy -m 0755 /run/hushproxy /var/lib/hushproxy /var/log/hushproxy
install -d -o hushproxy-matcher -m 0755 /run/hushproxy-matcher /var/lib/hushproxy-matcher
runuser -u hushproxy-matcher -- env HUSHPROXY_OPERATOR_UID=1500 HUSHPROXY_PROXY_UID="$(id -u hushproxy)" \
  RUNTIME_DIRECTORY=/run/hushproxy-matcher STATE_DIRECTORY=/var/lib/hushproxy-matcher \
  CONFIGURATION_DIRECTORY=/etc/hushproxy /opt/hushproxy/venv/bin/python -I -m hushproxy match &
runuser -u hushproxy -- env RUNTIME_DIRECTORY=/run/hushproxy \
  STATE_DIRECTORY=/var/lib/hushproxy LOGS_DIRECTORY=/var/log/hushproxy \
  CONFIGURATION_DIRECTORY=/etc/hushproxy /opt/hushproxy/venv/bin/python -I -m hushproxy serve &
for _ in $(seq 100); do
  if [ -S /run/hushproxy-matcher/secrets.sock ] && [ -e /var/lib/hushproxy/mitmproxy-ca.pem ]; then break; fi
  sleep 0.1
done
sleep 0.3
runuser -u op -- /opt/hushproxy/venv/bin/python -I -c '
from hushproxy._loader import Link
Link("/run/hushproxy-matcher/secrets.sock").ask({"add": ["Zq8vT2mLx9Rw4KpN7sYb"], "complete": True})'
touch /var/lib/hushproxy/marker.key # as the one-process version left it
"${install[@]}" > /tmp/second 2>&1 || { cat /tmp/second; fail "second install"; }
grep -q "loaded, report only: 1 secrets" /tmp/second || { cat /tmp/second; fail "status"; }
for key in /var/lib/hushproxy/mitmproxy-ca.pem /var/lib/hushproxy-matcher/marker.key; do
  [ -s "$key" ] || fail "no $key"
  if runuser -u op -- cat "$key" > /dev/null 2>&1; then fail "the operator reads $key"; fi
done
[ ! -e /var/lib/hushproxy/marker.key ] || fail "the key of the one-process version is left"
[ -z "$(find /opt/hushproxy ! -type l \( ! -user root -o -perm /022 \))" ] || fail "writable by others in /opt"
kill %1 %2
bash /tmp/install.sh uninstall --operator op > /dev/null
left=$(find /opt /etc /var /run /usr/local -xdev -name '*hushproxy*')
[ -z "$left" ] || fail "left after uninstall: $left"
echo ok
