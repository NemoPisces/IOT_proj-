import time
p = '/arm_now.py'
s = open(p).read()
a, b = s.index('# 1.'), s.index('# 2.')
wifi = "# 1. Keep an existing Wi-Fi connection; initialise the radio only if disconnected.\n_sta = network.WLAN(network.STA_IF)\nif not _sta.isconnected():\n    _sta.active(False)\n    time.sleep(1)\n    _sta.active(True)\n    time.sleep(1)\n    try:\n        _sta.scan()\n    except OSError:\n        pass\n    _sta.connect(config.SSID, config.PASSWORD)\n    for _wifi_wait in range(60):\n        if _sta.isconnected():\n            break\n        if _wifi_wait % 10 == 0:\n            print('WIFI waiting', _wifi_wait, 's; status', _sta.status())\n        time.sleep(1)\nif not _sta.isconnected():\n    raise OSError('wifi_not_connected: SSID=%s status=%s' % (config.SSID, _sta.status()))\nprint('WIFI OK', _sta.ifconfig()[0])\n\n"
updated = s[:a] + wifi + s[b:]
compile(updated, p, 'exec')
with open('/arm_now.wifi-backup-%s.py' % time.ticks_ms(), 'w') as f:
    f.write(s)
with open(p, 'w') as f:
    f.write(updated)
print('Da sua arm_now.py; NTP va ARM giu nguyen')
exec(updated)
