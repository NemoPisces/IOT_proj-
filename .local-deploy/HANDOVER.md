# Trien khai lai ban FULL - 11/11/2026

Nguon: D:\Downloadgg\hybrid-iot-security-FULL\hybrid-iot-security
Su dung cac Dockerfile, Compose, firmware, Collector, SOAR, AI Agent va rules co san trong ban FULL. Khong thay the bang project mau.

## Truy cap
- Dashboard goc: http://127.0.0.1:8765/physical01
- Wazuh: https://127.0.0.1:8443
- Ollama: http://127.0.0.1:11434 (model qwen3:1.7b)
- MQTT TLS: 192.168.100.180:8883, SNI iot-broker.lab
- Tai khoan Wazuh giu nguyen trong infrastructure/wazuh/local/credentials.json; khong sao chep mat khau vao bao cao.

## Chay lai
Trong PowerShell:
& 'D:\Downloadgg\hybrid-iot-security-FULL\hybrid-iot-security\.local-deploy\Start-Full.ps1'

Cau hinh may nam trong .local-deploy: core.override.yml, siem.override.yml, ai.override.yml, deployment.json.
Giu ten project/container broker goc de SOAR DockerBroker hoat dong.
Volume moi co tien to hybrid-iot-full-20261111. Volume cu duoc giu lai, khong tai su dung cho cac container moi.
Ollama dung CPU va bind model co san tren D. Khong can tai lai model.
Dashboard va cac lenh SOAR/AI CLI chay bang .venv tren host theo kien truc goc. Vulnerable gateway la chuong trinh lab chay thu cong theo START_HERE_AI.md; khong tu dong khoi dong hay ARM.
Du an, Python venv va cau hinh trien khai nam tren D. Vi tri luu image/volume vat ly van do Docker Desktop quan ly; khong doi Docker configuration.

## Kiem chung thuc te
- 8 container running; Mosquitto va Collector healthy.
- Broker TLS 1.3, xac minh CA va hostname thanh cong.
- Wazuh Indexer GREEN; SOAR sync truy van TLS thanh cong, che do propose_only_no_execution.
- Dashboard goc HTTP 200, Wazuh HTTPS 200. HTTPS probe bo qua trust store cua Windows cho CA lab; SOAR van xac minh CA.
- Collector giu marker trong volume sau restart; marker da don dep.
- Ollama chat API tra OK., done=true.
- 209 test trong hai nhom dau pass. Nhom thu ba tren ma goc: 54 pass, 1 fail do test token cu mau thuan firmware da bo token. Da thu sua ky vong de xac minh 55 pass, sau do KHOI PHUC test goc theo yeu cau giu nguyen san pham. Khong bao toan bo test goc pass.
- Chi kiem thu ngoai tuyen/mocked GPIO; khong chay tan cong, simulator dich vu hay dieu khien thiet bi.
- Chi tiet: verification.json, inference.json. Danh muc container/image truoc khi xoa: backups/before-clean-20261111.

## Con lai
ESP32/Thonny de sau theo lua chon nguoi dung. Thonny hien bao COM7 port not found. Chua nap firmware, chua xac minh PIR/gesture/den/quat hay chuoi phat hien-phong thu tren phan cung.
Cac evidence/local da co san trong ban FULL duoc giu nguyen, khong coi bang chung lich su la ket qua kiem thu thiet bi moi.
Docker da phuc hoi loi WSL data disk resource busy bang dung WSL va khoi dong Docker lai; khong doi ACL hay Docker configuration.
