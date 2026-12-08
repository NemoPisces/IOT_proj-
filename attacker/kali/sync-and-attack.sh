#!/usr/bin/env bash
# sync-and-attack.sh  -  Dong bo gio Kali (qua HTTPS, khong can NTP) roi chay don.
#
# Vi sao: hotspot dien thoai thuong chan NTP (UDP 123) nen gio Kali sai,
# khien moi don co issued_at lech -> simulator/board tu choi "expired_or_future".
# Script lay gio UTC tu header Date cua mot server HTTPS (cong 443, hotspot cho qua)
# roi set dong ho, sau do chay attack.py.
#
# Dung:
#   bash sync-and-attack.sh                 # mac dinh case 'door'
#   bash sync-and-attack.sh sensor-spoof    # case khac
#   bash sync-and-attack.sh cmdflood --count 25
#   bash sync-and-attack.sh --sync-only     # chi dong bo gio (de tu chay atk/attack sau)
set -u
BUNDLE="${BUNDLE:-$HOME/KALI_BUNDLE_SC01}"
TIMEHOSTS=("https://www.google.com" "https://www.cloudflare.com" "https://example.com")

echo "[*] Dang lay gio UTC qua HTTPS (khong dung NTP)..."
D=""
for h in "${TIMEHOSTS[@]}"; do
  D=$(curl -sI --max-time 6 "$h" 2>/dev/null | grep -i '^date:' | sed 's/^[Dd]ate:[[:space:]]*//' | tr -d '\r')
  [ -n "$D" ] && break
done

if [ -z "$D" ]; then
  echo "[!] Khong lay duoc gio qua HTTPS (hotspot co the khong co Internet)."
  echo "    Lay gio chuan tren HOST:  docker exec hybrid-iot-security-smart-door-1 date -u '+%Y-%m-%d %H:%M:%S'"
  echo "    Roi set tay tren Kali:    sudo date -u -s 'YYYY-MM-DD HH:MM:SS'"
  exit 1
fi

if sudo date -u -s "$D" >/dev/null 2>&1; then
  echo "[OK] Da dong bo dong ho Kali: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
else
  echo "[!] Set gio that bai (can sudo). Thu: sudo date -u -s \"$D\""
  exit 1
fi

# --sync-only: chi dong bo roi dung
if [ "${1:-}" = "--sync-only" ]; then
  echo "[*] Da dong bo gio. Gio ban co the chay attack.py hoac cac lenh atk."
  exit 0
fi

CASE="${1:-door}"
shift || true
if [ ! -f "$BUNDLE/attack.py" ]; then
  echo "[!] Khong thay $BUNDLE/attack.py. Dat bien BUNDLE=... cho dung thu muc."
  exit 1
fi
cd "$BUNDLE" || exit 1
echo "[*] Chay don: python attack.py $CASE --execute $*"
python attack.py "$CASE" --execute "$@"
