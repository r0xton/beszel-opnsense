#!/bin/sh
# Downloads the monthly DB-IP "IP to Country Lite" database (CC BY 4.0, https://db-ip.com)
# and replaces the current one atomically once it has been validated.
# Nothing is sent except the download request itself.
set -eu
DIR=${GEOIP_DIR:-/var/db/beszel-opnsense/geoip}
DB="$DIR/dbip-country-lite.mmdb"
COLLECTOR=/usr/local/libexec/beszel-opnsense/beszel-opnsense.py
umask 022
mkdir -p "$DIR"
TMP=$(mktemp -d "$DIR/.update.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
ok=
for month in "$(date -u +%Y-%m)" "$(date -u -v-1m +%Y-%m)"; do
    if fetch -q -T 120 -o "$TMP/db.mmdb.gz" "https://download.db-ip.com/free/dbip-country-lite-$month.mmdb.gz"; then
        ok=$month
        break
    fi
done
[ -n "$ok" ] || { echo 'beszel-opnsense: GeoIP download failed' >&2; exit 1; }
gunzip "$TMP/db.mmdb.gz"
/usr/local/bin/python3 -I -B "$COLLECTOR" --check-geoip "$TMP/db.mmdb"
chmod 0644 "$TMP/db.mmdb"
mv -f "$TMP/db.mmdb" "$DB"
echo "beszel-opnsense: GeoIP database updated (DB-IP Country Lite $ok)"
