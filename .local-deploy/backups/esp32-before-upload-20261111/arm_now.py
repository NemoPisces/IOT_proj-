# arm_now.py - one-shot lab bring-up: Wi-Fi + NTP time sync + local ARM.
# Run at a FRESH repl right after a soft reboot (Ctrl-D then Ctrl-C), with:
#     exec(open('arm_now.py').read())
# Needs internet on the current Wi-Fi (NTP, outbound UDP 123). Replaces the
# manual RTC snippet so the clock can never drift past the 15s command TTL.
import time
import network
import config

ARM_SECONDS = 180  # firmware hard cap is 180

# 1. Ensure Wi-Fi (STA) is connected.
_sta = network.WLAN(network.STA_IF)
# Fully reset the radio first so switching networks never hits
# "Wifi Internal State Error" from a stale association to the old AP.
try:
    _sta.disconnect()
except Exception:
    pass
_sta.active(False)
time.sleep(0.5)
_sta.active(True)
time.sleep(0.5)
if not _sta.isconnected():
    _sta.connect(config.SSID, config.PASSWORD)
for _ in range(40):  # up to ~20s
    if _sta.isconnected():
        break
    time.sleep(0.5)
if not _sta.isconnected():
    raise OSError('wifi_not_connected: kiem lai Wi-Fi ' + repr(config.SSID))
print('WIFI OK', _sta.ifconfig()[0])

# 2. NTP time sync (RTC set to UTC). Retry a few times.
import ntptime
try:
    ntptime.timeout = 5
except Exception:
    pass
_synced = False
for _ in range(10):
    try:
        ntptime.settime()
        _synced = True
        break
    except Exception as _e:
        print('ntp retry:', _e)
        time.sleep(1)
if not _synced or time.gmtime()[0] < 2026:
    raise OSError('ntp_failed: khong lay duoc gio UTC (kiem internet P603)')
print('RTC OK', time.gmtime())

# 3. Disable the board HTTP server for the lab session (avoid EADDRINUSE).
import asyncio
try:
    asyncio.new_event_loop()
except Exception as _e:
    print('loop reset:', _e)


async def _no_http(cb, host, port, *a, **k):
    class _S:
        def close(self):
            pass

        async def wait_closed(self):
            pass

    return _S()


asyncio.start_server = _no_http

# 4. Light stays command-only (motion will NOT drive it), then ARM locally.
import main as app
app.change_light_mode('manual')
import lab_physical01
# Replay demo path: PAJ UP/DOWN is routed through the lab Gateway before GPIO.
lab_physical01.run_remote(arm_seconds=ARM_SECONDS, gesture_to_mqtt=True)
