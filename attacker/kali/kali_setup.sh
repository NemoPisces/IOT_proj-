#!/usr/bin/env bash
# Prepare the Kali attacker bundle and verify TLS reachability. Sends no MQTT command.
set -u
cd "$(dirname "$0")"
ok(){ echo "  [OK]   $*"; }
bad(){ echo "  [LỖI]  $*"; FAIL=1; }
FAIL=0

for f in attack.py ca.pem config.private.json requirements.txt; do
  [ -f "$f" ] && ok "$f" || bad "thiếu $f"
done
[ "$FAIL" = 1 ] && { echo "Dừng: gói không đầy đủ."; exit 1; }

HOST_IP="${1:-$(python3 -c "import json;print(json.load(open('config.private.json'))['host_ip'])")}" 
python3 - "$HOST_IP" <<'PY'
import ipaddress, json, sys
from pathlib import Path
p = Path('config.private.json')
d = json.loads(p.read_text())
d['host_ip'] = str(ipaddress.ip_address(sys.argv[1]))
p.write_text(json.dumps(d, separators=(',', ':')) + '\n')
PY
if [ "$?" != 0 ]; then echo "IP host không hợp lệ."; exit 1; fi
chmod 600 config.private.json 2>/dev/null

echo "[1/4] Cài công cụ và môi trường Python"
NEED_APT=0
command -v nc >/dev/null 2>&1 || NEED_APT=1
command -v openssl >/dev/null 2>&1 || NEED_APT=1
python3 -c 'import venv' >/dev/null 2>&1 || NEED_APT=1
if [ "$NEED_APT" = 1 ]; then
  sudo apt-get update -qq && sudo apt-get install -y -qq python3-venv netcat-openbsd openssl >/dev/null 2>&1 \
    || { echo "Không cài được công cụ hệ thống; nhập sudo password và để lệnh chạy xong."; exit 1; }
else
  echo "  [OK]   nc, openssl và python venv đã có"
fi
python3 -m venv .venv || { echo "Không tạo được .venv"; exit 1; }
. .venv/bin/activate
pip install -q -r requirements.txt || { echo "Không cài được dependency"; exit 1; }

echo "[2/4] Ánh xạ TLS iot-broker.lab -> $HOST_IP"
sudo sed -i '/iot-broker\.lab/d' /etc/hosts
echo "$HOST_IP iot-broker.lab" | sudo tee -a /etc/hosts >/dev/null
[ "$(getent hosts iot-broker.lab | awk '{print $1}')" = "$HOST_IP" ] || { echo "Ánh xạ hosts chưa đúng"; exit 1; }

echo "[3/4] Kiểm tra giờ và TCP/TLS"
sudo timedatectl set-ntp true 2>/dev/null || true
nc -vz -w5 "$HOST_IP" 8883 || { echo "Không tới được broker:8883; kiểm tra mạng Kali/Windows."; exit 1; }
echo | openssl s_client -connect "iot-broker.lab:8883" -servername iot-broker.lab -CAfile ca.pem -verify_return_error 2>&1 \
  | grep -q "Verify return code: 0" || { echo "TLS verify thất bại; không tắt kiểm tra TLS."; exit 1; }

echo "[4/4] Đã sẵn sàng; chưa gửi lưu lượng MQTT."
. .venv/bin/activate
python attack.py door
python attack.py sensor-spoof
echo "Chọn đúng một bài sau khi phía Windows đã sẵn sàng:"
echo "  python attack.py door --execute | tee kali-door.jsonl"
echo "  python attack.py sensor-spoof --execute | tee kali-temperature-spoof.jsonl"
echo "  python attack.py cmdflood --execute | tee kali-command-flood.jsonl"
