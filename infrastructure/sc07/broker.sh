#!/bin/sh
set -eu
umask 077
mkdir -p /tmp/sc07-auth
cp /run/secrets/password_file /tmp/sc07-auth/password_file
cp /mosquitto/config/acl /tmp/sc07-auth/acl
chmod 600 /tmp/sc07-auth/password_file /tmp/sc07-auth/acl
exec mosquitto -c /mosquitto/config/mosquitto.conf
