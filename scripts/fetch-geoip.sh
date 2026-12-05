#!/bin/sh
# Download the free DB-IP Lite city (with country fallback) and ASN databases (CC BY 4.0, https://db-ip.com)
# into a folder, for the news server host lookup. RustyGet reads them locally via pread,
# so no server address is ever sent anywhere to be located.
# Usage: scripts/fetch-geoip.sh DEST_DIR
# A failed download only warns: host lookup then shows addresses and connect times
# without city, country and network.
set -u
dest="${1:?usage: fetch-geoip.sh DEST_DIR}"
mkdir -p "$dest"
status=0
year=$(date -u +%Y)
month=$(date -u +%m)
prev_month=$(expr "$month" - 1)
prev_year=$year
if [ "$prev_month" -eq 0 ]; then prev_month=12; prev_year=$(expr "$year" - 1); fi
this_month="$year-$month"
last_month=$(printf '%s-%02d' "$prev_year" "$prev_month")

download_kind() {
    kind="$1"
    file="$dest/dbip-$kind-lite.mmdb"
    for stamp in "$this_month" "$last_month"; do
        url="https://download.db-ip.com/free/dbip-$kind-lite-$stamp.mmdb.gz"
        if curl -fsSL --retry 2 "$url" -o "$file.gz.part" && gunzip -c "$file.gz.part" > "$file.part" && [ -s "$file.part" ]; then
            mv "$file.part" "$file"
            rm -f "$file.gz.part"
            echo "fetch-geoip: $file"
            return 0
        fi
    done
    rm -f "$file.gz.part" "$file.part"
    return 1
}

if ! download_kind city; then
    echo "fetch-geoip: warning: could not download the DB-IP city database; falling back to country" >&2
    if ! download_kind country; then
        echo "fetch-geoip: warning: could not download the DB-IP country database" >&2
        status=1
    fi
fi

if ! download_kind asn; then
    echo "fetch-geoip: warning: could not download the DB-IP asn database" >&2
    status=1
fi

[ "$status" = 0 ] && printf '%s\n' "IP geolocation by DB-IP (https://db-ip.com), licensed CC BY 4.0." > "$dest/NOTICE"
exit 0
