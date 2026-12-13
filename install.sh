#!/bin/sh
# Installs beszel-opnsense on an OPNsense firewall. Run as root from the repository directory.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo 'Run as root on the OPNsense firewall.' >&2; exit 1; }
[ -d /usr/local/opnsense ] && [ -x /usr/local/bin/python3 ] && [ -x /sbin/pfctl ] || {
    echo 'This does not look like OPNsense (python3, pfctl and /usr/local/opnsense are required).' >&2; exit 1; }

# Test against the live system before installing anything.
TEST=$(mktemp -d)
trap 'rm -rf "$TEST"' EXIT
/usr/local/bin/python3 -I -B ./beszel-opnsense.py --once --output "$TEST/m.prom" --agent-config "$TEST/a.yml"
grep -q '^opnsense_collection_success 1$' "$TEST/m.prom" || { cat "$TEST/m.prom"; echo 'Test run failed.' >&2; exit 1; }

install -d -o root -g wheel -m 0755 /usr/local/libexec/beszel-opnsense /var/db/beszel-opnsense /var/db/beszel-opnsense/geoip
install -o root -g wheel -m 0755 beszel-opnsense.py geoip-update.sh /usr/local/libexec/beszel-opnsense/
install -o root -g wheel -m 0755 rc.d/beszel_opnsense /usr/local/etc/rc.d/beszel_opnsense
install -o root -g wheel -m 0644 configd/actions_beszelopnsense.conf /usr/local/opnsense/service/conf/actions.d/
service configd restart >/dev/null

[ -f /etc/rc.conf.d/beszel_opnsense ] || printf 'beszel_opnsense_enable="YES"\nbeszel_opnsense_args="--lang %s"\n' "${LANG_CHARTS:-en}" > /etc/rc.conf.d/beszel_opnsense
[ -f /var/db/beszel-opnsense/geoip/dbip-country-lite.mmdb ] || \
    configctl beszelopnsense geoip-update || echo 'Note: GeoIP download failed; country charts stay empty until it succeeds.' >&2
service beszel_opnsense restart

cat <<'MSG'

beszel-opnsense is running. Next steps:
  1. Point the Beszel agent at the generated chart config and restart it:
       CONFIG=/var/db/beszel-opnsense/agent-config.yml
  2. Schedule the monthly GeoIP update: System > Settings > Cron, command
       "beszel-opnsense: update GeoIP country database".
  3. Enable "Log" on the pass rules of your port forwards to count connections from the internet.
MSG
