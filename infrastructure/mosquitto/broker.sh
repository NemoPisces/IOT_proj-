#!/bin/sh
# Rotate broker evidence logs; HUP reopens the current log file.
set -eu
umask 077
mkdir -p /tmp/broker-auth
cp /run/secrets/password_file /tmp/broker-auth/password_file
cp /mosquitto/config/acl /tmp/broker-auth/acl
chmod 600 /tmp/broker-auth/password_file /tmp/broker-auth/acl
mosquitto -c /mosquitto/config/mosquitto.conf &
broker_pid=$!
trap 'kill -TERM "$broker_pid" 2>/dev/null || true; wait "$broker_pid" || true; exit 0' TERM INT
while kill -0 "$broker_pid" 2>/dev/null; do
    sleep 5 &
    wait $! || true
    log=/mosquitto/log/broker.log
    if [ -f "$log" ] && [ "$(wc -c < "$log")" -ge 5242880 ]; then
        [ ! -f "$log.2" ] || mv "$log.2" "$log.3"
        [ ! -f "$log.1" ] || mv "$log.1" "$log.2"
        mv "$log" "$log.1"
        kill -HUP "$broker_pid" 2>/dev/null || true
    fi
done
wait "$broker_pid"
