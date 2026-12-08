"""Bounded authorized lab probe; 25 TCP connections, no MQTT actuator commands."""
import ipaddress
import socket
import sys
import time

if len(sys.argv)!=3 or sys.argv[2]!='--execute':
    raise SystemExit('Usage: python3 mqtt_connection_burst.py PRIVATE_HOST_IP --execute')
host=ipaddress.ip_address(sys.argv[1])
if not host.is_private or host.is_loopback:raise SystemExit('Use the private lab host IP')
for index in range(25):
    try:
        with socket.create_connection((str(host),8883),timeout=1):print(index+1,'connected')
    except OSError as exc:print(index+1,type(exc).__name__)
    time.sleep(0.1)
