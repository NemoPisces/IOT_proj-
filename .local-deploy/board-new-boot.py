# Runs on every boot, before main.py.
# The ESP32 RTC resets to year 2000 after power loss and mqtt_bridge refuses to
# connect TLS without a valid UTC clock, so sync it from NTP here.
# boot.py is not one of the integrity-tracked files (main/mqtt_bridge/command_policy).
import time


def _sync_clock():
    try:
        if time.gmtime()[0] >= 2026:
            return
        import network
        import ntptime
        import config
        sta = network.WLAN(network.STA_IF)
        sta.active(True)
        if not sta.isconnected():
            sta.connect(config.SSID, config.PASSWORD)
            started = time.ticks_ms()
            while not sta.isconnected() and time.ticks_diff(time.ticks_ms(), started) < 15000:
                time.sleep_ms(200)
        if not sta.isconnected():
            print("boot clock sync skipped: no Wi-Fi")
            return
        for host in ("pool.ntp.org", "time.google.com", "time.cloudflare.com"):
            try:
                ntptime.host = host
                ntptime.settime()  # sets the RTC to UTC
                print("boot clock synced via", host, time.gmtime()[:6])
                return
            except OSError:
                pass
        print("boot clock sync failed: NTP unreachable")
    except Exception as exc:
        print("boot clock sync skipped:", type(exc).__name__)


_sync_clock()
