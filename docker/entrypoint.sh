#!/usr/bin/env sh
set -e

# create downloads if not exist
if [ ! -d /downloads ]; then
    mkdir -p /downloads
fi

# delete lock file if found
if [ -f /downloads/rustyget.lock ]; then
    rm /downloads/rustyget.lock
fi
if [ -f /downloads/nzbget.lock ]; then
    rm /downloads/nzbget.lock
fi

# change userid and groupid
PUID=${PUID:-1000}
PGID=${PGID:-1000}
if [ "$PGID" != "$(id -g user)" ]; then
    groupmod -o -g "$PGID" users >/dev/null
fi
if [ "$PUID" != "$(id -u user)" ]; then
    usermod -o -u "$PUID" user >/dev/null
fi

# create default config if not exist
if [ ! -f /config/rustyget.conf ]; then
    if [ -f /config/nzbget.conf ]; then
        cp /config/nzbget.conf /config/rustyget.conf
    else
        cp /app/rustyget/share/rustyget/rustyget.conf /config/rustyget.conf
    fi
fi

# parse env vars to options
# Any arguments given to the container (for example "-o QueueDir=/config/queue")
# are passed on to rustyget after these.
OPTIONS=""
if [ ! -z "${RUSTYGET_USER:-${NZBGET_USER}}" ]; then
    OPTIONS="${OPTIONS}-o ControlUsername=${RUSTYGET_USER:-${NZBGET_USER}} "
fi
if [ ! -z "${RUSTYGET_PASS:-${NZBGET_PASS}}" ]; then
    OPTIONS="${OPTIONS}-o ControlPassword=${RUSTYGET_PASS:-${NZBGET_PASS}} "
fi

if [ "$(id -u)" -eq 0 ]; then
    chown user:users /config/rustyget.conf

    chown user:users /config || CONFIG_CHOWN_STATUS=$?
    if [ ! -z $CONFIG_CHOWN_STATUS ]; then
        echo "*** Could not set permissions on /config ; this container may not work as expected ***"
    fi

    chown user:users /downloads || DOWNLOADS_CHOWN_STATUS=$?
    if [ ! -z $DOWNLOADS_CHOWN_STATUS ]; then
        echo "*** Could not set permissions on /downloads ; this container may not work as expected ***"
    fi

    exec su-exec user:users /app/rustyget/rustyget -s -c /config/rustyget.conf -o OutputMode=log ${OPTIONS} "$@"
else
    exec /app/rustyget/rustyget -s -c /config/rustyget.conf -o OutputMode=log ${OPTIONS} "$@"
fi
