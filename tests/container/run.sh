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
grep -q "no secrets after" /tmp/first || { cat /tmp/first; fail "first install, exit $code"; }

for name in run lib log; do
  install -d -o hushproxy -m 0755 "/$([ $name = run ] || echo var/)$name/hushproxy"
done
runuser -u hushproxy -- env HUSHPROXY_OPERATOR_UID=1500 RUNTIME_DIRECTORY=/run/hushproxy \
  STATE_DIRECTORY=/var/lib/hushproxy LOGS_DIRECTORY=/var/log/hushproxy \
  CONFIGURATION_DIRECTORY=/etc/hushproxy /opt/hushproxy/venv/bin/python -I -m hushproxy serve &
for _ in $(seq 100); do
  if [ -S /run/hushproxy/secrets.sock ]; then break; fi
  sleep 0.1
done
sleep 0.3
runuser -u op -- /opt/hushproxy/venv/bin/python -I -c '
from hushproxy._loader import Proxy
Proxy("/run/hushproxy/secrets.sock").ask({"add": ["Zq8vT2mLx9Rw4KpN7sYb"], "complete": True})'
"${install[@]}" > /tmp/second 2>&1 || { cat /tmp/second; fail "second install"; }
grep -q "loaded, report only: 1 secrets" /tmp/second || { cat /tmp/second; fail "status"; }
if runuser -u op -- cat /var/lib/hushproxy/mitmproxy-ca.pem > /dev/null 2>&1; then fail "the operator reads the key"; fi
[ -z "$(find /opt/hushproxy ! -type l \( ! -user root -o -perm /022 \))" ] || fail "writable by others in /opt"
kill %1
bash /tmp/install.sh uninstall --operator op > /dev/null
left=$(find /opt /etc /var /run /usr/local -xdev -name '*hushproxy*')
[ -z "$left" ] || fail "left after uninstall: $left"
echo ok
