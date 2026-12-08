"""Build a Vietnamese lab scenario and incident response handbook."""
from pathlib import Path
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'docs/deliverables/Hybrid_IoT_Attack_Scenarios_and_Response_Playbooks_VI.docx'
doc = Document()
sec = doc.sections[0]
sec.page_width, sec.page_height = Inches(8.5), Inches(11)
sec.top_margin = sec.bottom_margin = Inches(.7)
sec.left_margin = sec.right_margin = Inches(.8)
for name in ('Normal', 'Title', 'Subtitle', 'Heading 1', 'Heading 2', 'Heading 3'):
    st = doc.styles[name]
    st.font.name = 'Arial'
    st.font.color.rgb = RGBColor(0,0,0)
doc.styles['Normal'].font.size = Pt(11)
doc.styles['Normal'].paragraph_format.space_after = Pt(6)
doc.styles['Normal'].paragraph_format.line_spacing = 1.08
doc.styles['Title'].font.size = Pt(26)
doc.styles['Heading 1'].font.size = Pt(18)
doc.styles['Heading 2'].font.size = Pt(12)
doc.styles['Heading 2'].paragraph_format.space_before = Pt(10)
doc.styles['Heading 2'].paragraph_format.space_after = Pt(5)
for name in ('Heading 1','Heading 2','Heading 3'):
    doc.styles[name].paragraph_format.keep_with_next = True
doc.core_properties.title = 'Kịch bản tấn công và playbook ứng phó cho hệ thống Hybrid IoT'
doc.core_properties.author = 'Hybrid IoT Security Project'
doc.core_properties.subject = 'Authorized local laboratory scenarios and incident response'
footer = sec.footer.paragraphs[0]
footer.alignment = WD_ALIGN_PARAGRAPH.RIGHT
footer.add_run('Hybrid IoT Security  |  ').font.size = Pt(9)
field = OxmlElement('w:fldSimple'); field.set(qn('w:instr'),'PAGE'); footer._p.append(field)

def p(text, bold=False):
    x=doc.add_paragraph(); x.add_run(text).bold=bold; return x
def h(text): doc.add_heading(text,2)
def page(title):
    doc.add_page_break(); doc.add_heading(title,1)
def steps(items):
    for i,t in enumerate(items,1):
        x=doc.add_paragraph(); x.paragraph_format.left_indent=Inches(.16)
        x.add_run(f'{i}. ').bold=True; x.add_run(t)
def code(text):
    for line in text.strip().splitlines():
        x=doc.add_paragraph(); x.paragraph_format.space_after=Pt(1)
        x.paragraph_format.line_spacing=1
        r=x.add_run(line); r.font.name='Consolas'; r.font.size=Pt(9)
def table(headers, rows, widths):
    t=doc.add_table(rows=1,cols=len(headers)); t.autofit=False
    t.alignment=WD_TABLE_ALIGNMENT.CENTER
    for c,w in zip(t.columns,widths):c.width=Inches(w)
    for i,s in enumerate(headers):t.rows[0].cells[i].text=s
    for values in rows:
        for c,s in zip(t.add_row().cells,values):c.text=str(s)
    for ri,row in enumerate(t.rows):
        for i,c in enumerate(row.cells):
            c.width=Inches(widths[i]);c.vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.CENTER
            pr=c._tc.get_or_add_tcPr()
            shade=OxmlElement('w:shd');shade.set(qn('w:fill'),'DCE6EF' if ri==0 else 'FFFFFF');pr.append(shade)
            margins=OxmlElement('w:tcMar')
            for side in ('top','left','bottom','right'):
                e=OxmlElement('w:'+side);e.set(qn('w:w'),'85');e.set(qn('w:type'),'dxa');margins.append(e)
            pr.append(margins)
            borders=OxmlElement('w:tcBorders')
            for side in ('top','left','bottom','right'):
                e=OxmlElement('w:'+side);e.set(qn('w:val'),'single');e.set(qn('w:sz'),'4');e.set(qn('w:color'),'D9D9D9');borders.append(e)
            pr.append(borders)
            for para in c.paragraphs:
                para.paragraph_format.space_after=Pt(3)
                for r in para.runs:r.font.size=Pt(10);r.bold=ri==0
        nr=OxmlElement('w:cantSplit');row._tr.get_or_add_trPr().append(nr)
    repeat=OxmlElement('w:tblHeader');t.rows[0]._tr.get_or_add_trPr().append(repeat)
    doc.add_paragraph().paragraph_format.space_after=Pt(0)

doc.add_heading('Kịch bản tấn công và playbook ứng phó cho hệ thống Hybrid IoT',0)
p('Hướng dẫn thực hành và nghiệm thu trong mạng phòng lab',True)
p('Phiên bản 1.0  |  Ngày 30 tháng 10 năm 2026')
h('Mục đích')
p('Tài liệu hướng dẫn người thực hiện đồ án tạo sự kiện kiểm thử có kiểm soát, thu bằng chứng, nhận diện đúng bản chất sự cố, phát cảnh báo và xử lý có thể hoàn tác. Mỗi kịch bản đi từ điều kiện đầu vào đến tiêu chí đạt, không lấy việc gửi được một gói MQTT làm bằng chứng thiết bị đã thực thi.')
p('Phạm vi gồm ESP32-S3 điều khiển hai quạt, PAJ7620U2, PIR và đèn; năm thiết bị Python mô phỏng; Mosquitto; collector; cùng thiết kế tích hợp Suricata, Wazuh và SOAR. AI chỉ hỗ trợ phân tích. Không thực hiện quét, thử mật khẩu hoặc phát lưu lượng ra ngoài tài sản lab đã xác nhận.')
h('Kết luận triển khai')
p('MQTT, telemetry và điều khiển hai quạt đã có bằng chứng thực tế. Các thử lệnh sai, hết hạn và lặp đã đạt trên board. Suricata, Wazuh, SOAR và AI ở đây là thiết kế cho các phase tiếp theo; chưa có bằng chứng PCAP, cảnh báo SIEM hoặc hành động SOAR chạy thật. Tài liệu này không thay thế các bước nghiệm thu đó.')
table(['Mức bằng chứng','Cách đọc tài liệu'],[
('Đã kiểm chứng','Có kết quả test hoặc quan sát được lưu trong repository.'),
('Có sẵn để kiểm thử','Code hoặc công cụ đã tồn tại; phải chạy lại để có bằng chứng cho buổi demo.'),
('Thiết kế đề xuất','Chưa triển khai; chỉ chạy sau khi hoàn thành điều kiện đầu vào ghi trong kịch bản.')],[1.65,5.25])
h('Cách dùng')
p('Đọc mục 1 đến 4 trước. Thực hiện SC01 làm đường cơ sở, sau đó chọn SC02 đến SC06. SC07 và SC08 bổ sung kiểm thử bảo vệ lệnh và Web. Dùng playbook ở mục 16 đến 18 để triage, phê duyệt, cô lập và khôi phục. Nguồn kỹ thuật chính thức và bằng chứng nội bộ nằm cuối tài liệu.')

page('1 Phạm vi và trạng thái hệ thống')
table(['Thành phần','Hiện trạng ngày 30 tháng 10 năm 2026'],[
('ESP32-S3','GPIO7 và GPIO6 điều khiển quạt; PAJ SDA8/SCL9; PIR GPIO4; đèn GPIO5. Web, gesture, PIR được giữ trong bản tích hợp.'),
('MQTT','Mosquitto 2.0.22; TLS LAN 10.33.162.2:8883; cổng host nội bộ 127.0.0.1:1884. ESP32 gần nhất: 10.33.162.27. IP phải kiểm tra lại sau DHCP.'),
('Danh tính','Mỗi device có username riêng. use_username_as_clientid=true; dùng cùng tài khoản đồng thời có thể ngắt session cũ.'),
('Collector','JSONL, dấu thời gian thu UTC, dấu thời gian thiết bị riêng, kiểm tra schema, theo dõi timeout và bất thường giá trị.'),
('Điều khiển','Gateway hiện chỉ xử lý request của node-red tới ESP32. Chưa có router lệnh lab-rate-test tới plug-01.'),
('IDS và SIEM','Chưa triển khai/kiểm chứng Suricata và Wazuh trong tiến trình hiện tại.'),
('SOAR và AI','Chưa triển khai. Playbook và schema trong tài liệu là yêu cầu thiết kế.')],[1.35,5.55])
h('Các kết quả đã xác nhận')
p('Người vận hành xác nhận hai quạt bật/tắt đúng qua MQTT; collector có fan_control và command_executed cùng correlation_id. Board nhận lại lệnh sau khi broker phục hồi mà không reset. Cử chỉ vẫn hoạt động lúc broker tắt; Web /status vẫn phản hồi. Không coi việc đọc /status là bằng chứng mọi nút Web đã được thử khi offline.')
p('Bốn kiểm thử trên board đạt: OFF hợp lệ được thực thi; cùng command_id bị bỏ qua; on là chuỗi bị từ chối; lệnh cũ 120 giây bị từ chối. Trong đợt broker offline, dropped_events tăng 25: có mất sự kiện khi bộ đệm đầy, không được tuyên bố lưu trữ không mất mát.')
h('Những điều chưa được coi là đạt')
p('Mất Wi-Fi và phục hồi đã hoãn để không ngắt kết nối làm việc của người dùng. Từ chối lệnh retained mới có kiểm thử host; chưa dùng retained command trên board thật. Các quy tắc SIEM, quyết định tự động, thu hồi identity và AI chưa có kết quả vận hành.')

page('2 Luồng bằng chứng và ranh giới tin cậy')
p('Luồng chính: device → Mosquitto → collector → Wazuh → SOAR → cơ chế thực thi được allowlist → sự kiện kết quả. Suricata bổ sung bằng chứng mạng. AI đọc bản sao bằng chứng đã lọc, không sở hữu quyền thực thi.')
table(['Nguồn','Có thể kết luận','Không tự kết luận'],[
('Broker','Username đã xác thực, topic được cho phép/từ chối, session kết nối.','Actor do JSON tự khai là đúng; fan đã quay.'),
('Device event','Board báo đã thực thi, nguồn gesture/web/mqtt/pir và GPIO output.','Có phản hồi cơ khí hoặc đo công suất thật.'),
('Collector','Dữ liệu hợp schema, thời gian thu, sự kiện timeout và bất thường.','Payload hợp lệ nghĩa là giá trị đáng tin; offline nghĩa là bị tấn công.'),
('Suricata','Flow và cảnh báo theo traffic thực sự thấy trên interface.','MQTT topic trong TLS; traffic Docker bridge không đi qua sensor.'),
('Wazuh','Rule khớp bằng chứng đã ingest, nhóm sự kiện theo điều kiện.','Mọi cảnh báo là một cuộc tấn công thành công.'),
('SOAR','Hành động đã đề xuất, phê duyệt, thực thi và kiểm chứng sau hành động.','API trả 200 nghĩa là cô lập đã hiệu lực.')],[1.1,2.9,2.9])
h('Trường tối thiểu để điều tra')
p('Giữ event_id, collected_at, device_timestamp, device_id, event_type, result, correlation_id, mqtt_topic, identity_basis, simulated và payload. Actor lấy từ topic ACL hoặc broker; không lấy trực tiếp từ payload do bên gửi điều khiển. Trường device_source chứa nguồn gốc thiết bị sau normalize; source cấp collector có thể chỉ là device.')
p('Khi nối log mạng và MQTT, dùng thời gian UTC và ánh xạ session broker với username, IP và port. NAT hoặc IP chia sẻ không đủ để xác định người gửi. Hiện parser từ chối publish giữ actor_id nhưng chưa có IP; không tự động chặn firewall theo IP suy đoán.')
h('Phân loại ban đầu')
p('Security: vi phạm ACL, lệnh bị lạm dụng có bằng chứng. Integrity: giá trị bất hợp lý cần xác minh. Availability: offline, timeout, queue overflow. Safety/operations: smoke alarm, nhiệt cao, cửa mở, motion ngoài giờ. Một sự kiện có thể cần điều tra nhưng chưa đủ để chuyển thành kết luận “thiết bị bị chiếm quyền”.')

page('3 Chuẩn bị buổi kiểm thử')
steps([
'Ghi run_id, người vận hành, thời gian bắt đầu UTC, danh sách container và thiết bị được phép. Xác nhận IP laptop/ESP32; không dùng IP cũ nếu mạng đã đổi.',
'Bảo đảm quạt và đèn có trạng thái an toàn. Chỉ dùng OFF khi thử lệnh sai/lặp. Không đưa tải điện thật vào các kịch bản năng lượng, khói hoặc cửa mô phỏng.',
'Kiểm tra broker và collector healthy. Đọc 10 heartbeat gần nhất; ghi boot_id và độ lệch thời gian. Thonny giữ Synchronize device real time clock, bỏ Use local time in real time clock.',
'Lưu baseline 60 giây. Dùng show_events.py để đọc collector; không mở subscriber bằng tài khoản collector đang chạy để tránh tranh session.',
'Giới hạn toàn buổi: mỗi kịch bản chỉ một mục tiêu; không quá 5 request/giây, 25 request/lần cho SC03; SC02 một publish; không brute force, không quét mạng.',
'Dừng ngay khi lệnh ảnh hưởng ngoài mục tiêu, quạt đổi trạng thái không dự kiến, credential xuất hiện trong log, collector mất dữ liệu không giải thích được hoặc rollback không sẵn sàng.'
])
h('Lệnh đọc trạng thái trên PowerShell')
code(r'''Set-Location F:\iot\hybrid-iot-security
docker ps --filter name=hybrid-iot-security
.\.venv\Scripts\python.exe scripts/show_events.py `
  --device esp32-s3-01 --last 10
$env:MQTT_TLS_TEST_HOST = '10.33.162.2'
.\.venv\Scripts\python.exe -m pytest tests/test_mqtt_tls.py -q''')
p('Lệnh TLS là kiểm thử chủ động nhưng có giới hạn, chỉ dùng identity test. Chỉ chạy khi IP listener đúng. Không chạy lại các suite Phase 1 đến 3 cũ trong buổi này: một số suite có thể recreate broker bằng overlay cũ hoặc dùng trùng account với board/gateway.')
h('Mật khẩu và bằng chứng')
p('Đọc credential từ infrastructure/secrets/credentials.json ở local; không nhúng mật khẩu vào câu lệnh, DOCX hoặc ảnh chụp. Không upload config.py, CA private key hay server key. Có thể lưu certificate CA công khai riêng. Evidence cần phân quyền, hash SHA256 và ghi ai thu; PCAP plaintext có thể chứa thông tin xác thực.')

page('4 Điểm quan sát và kiểm chứng Suricata')
p('Đây là quy trình đề xuất cho Phase 5, chưa được thực thi. Docker Desktop chạy Docker Engine trong VM và dùng thành phần chuyển tiếp mạng; một Ubuntu VM chỉ nối cùng Wi-Fi không mặc nhiên thấy unicast ESP32 ↔ laptop hoặc mọi gói giữa container. [S1]')
steps([
'Vẽ đường đi riêng: ESP32 → Wi-Fi → laptop:8883 → broker; simulator → Docker bridge → broker:1883. Chọn điểm capture nằm trên đường đi hoặc có SPAN/TAP/mirror đã cấu hình.',
'Ưu tiên sensor Ubuntu tại broker host/bridge nếu chuyển broker và simulator sang VM; phương án khác là capture trên Windows và phân tích PCAP offline. Chưa chuyển topology cho đến khi có phê duyệt phase.',
'Chạy tcpdump trên interface ứng viên, tạo một sự kiện OFF hợp lệ và một heartbeat. Xác minh PCAP có hai chiều, đúng endpoint, port và thời gian. Không có gói thì sửa topology, không tiếp tục tuyên bố phát hiện.',
'Kiểm tra file bằng tshark; ghi interface, filter, số gói và hash. Sau đó mới chạy Suricata trên chính PCAP hoặc interface đã đạt.',
'Bật EVE alert, flow, stats và tls; mqtt chỉ có ý nghĩa ở đoạn plaintext quan sát được. Xác nhận flow_id nối alert với flow và kiểm tra drop counters.'
])
h('Ví dụ Bash trên sensor Ubuntu đã chuẩn bị')
code('''# Replace only after interface and endpoints are verified.
IFACE=ens33
BOARD_IP=10.33.162.27
sudo timeout 30 tcpdump -i "$IFACE" -nn -s 0 -c 500 \\
  -w esp32-baseline.pcap "host $BOARD_IP and tcp port 8883"
tshark -r esp32-baseline.pcap -q -z conv,tcp
sha256sum esp32-baseline.pcap
sudo suricata -T -c /etc/suricata/suricata.yaml
mkdir -p suricata-proof
sudo suricata -r esp32-baseline.pcap \\
  -c /etc/suricata/suricata.yaml -l suricata-proof''')
h('Giới hạn giải mã')
p('Suricata có từ khóa MQTT khi parser nhận được MQTT; EVE lưu alert và metadata dạng JSON. Với MQTT/TLS 8883, không viết rule giả định nhìn thấy topic hoặc JSON ứng dụng. Dùng broker/collector để phát hiện SC02, SC03, SC05; IDS bổ sung flow và triệu chứng mạng. Không hạ TLS của ESP32 chỉ để tạo demo. [S2][S3][S4]')

page('5 Danh mục kịch bản và ngưỡng')
p('Ngưỡng dưới đây là lựa chọn kỹ thuật cho lab, không phải ngưỡng tiêu chuẩn của hãng. Các level Wazuh là đề xuất cần logtest và kiểm tra trên phiên bản triển khai.')
table(['Mã','Tình huống và điều kiện','Cảnh báo đề xuất'],[
('SC01','Điều khiển hợp lệ, heartbeat bình thường.','Không tạo security incident.'),
('SC02','Một mqtt_publish_denied vào topic commands được bảo vệ.','110201, level 7; ≥3 cùng actor/60s: level 10.'),
('SC03','Hơn 20 request hợp lệ về schema từ cùng actor trong cửa sổ trượt 10s.','110203, level 10; request thứ 21 bị rate limit.'),
('SC04','LWT OFFLINE hoặc không có live message >35s trong khi collector còn nối broker.','110204, level 5, availability.'),
('SC05','Nhiệt ngoài [-40,85] °C; ẩm ngoài [0,100]%; hoặc OFF và power_w>5 trong 3 mẫu.','110205, level 7, integrity anomaly.'),
('SC06','Một alert hợp lệ từ SC02/03/05 đi vào incident và SOAR.','Không tạo “AI attack”; phân tích và quyết định có kiểm soát.'),
('SC07','Lệnh sai kiểu, hết hạn hoặc command_id đã dùng.','Ghi rejection/duplicate; ≥3 rejection/60s mới nâng cảnh báo đề xuất.'),
('SC08','Web thiếu/sai token hoặc IP không được phép.','HTTP 403; ≥3 thất bại/60s đề xuất cảnh báo sau khi có log Web.')],[.65,3.85,2.4])
h('Chuẩn hóa đếm và chống cảnh báo giả')
p('Đếm theo actor đáng tin và mục tiêu, dùng thời gian thu làm cửa sổ; loại duplicate event_id, không đếm lại retained heartbeat. Reset bộ đếm theo run_id khi test, không sửa rule production chỉ để tạo kết quả đẹp. SC03 tính các request có schema hợp lệ, kể cả request bị rate limit; không đếm heartbeat như lệnh.')
p('Level 5 không đồng nghĩa nguy cơ tấn công thấp trong mọi ngữ cảnh: smoke ALARM hoặc cửa thật cần quy trình an toàn riêng. Trong lab, các giá trị khói/năng lượng/cửa đều mô phỏng, không dùng để kết luận môi trường vật lý có cháy hoặc xâm nhập.')

page('6 SC01 Hoạt động hợp lệ làm đường cơ sở')
p('Mục tiêu: chứng minh luồng điều khiển và thu bằng chứng trước khi đánh giá tấn công. Tình trạng: hai quạt MQTT, telemetry và nguồn gesture/PIR đã có bằng chứng; các thao tác còn lại phải ghi nhận trong từng buổi demo.')
h('Thực hiện từng bước')
steps([
'Ghi boot_id, hai đầu ra OFF và 60 giây heartbeat. Dùng tài khoản node-red thông qua script; chưa chạy dashboard khác cùng tài khoản.',
'Gửi ON rồi OFF quạt 1, cách nhau tối thiểu 3 giây. Người đứng cạnh board xác nhận quạt quay và dừng. Lặp lại với quạt 2.',
'Thử LEFT/RIGHT chọn quạt, UP/DOWN bật/tắt quạt chọn, NEAR/FAR cả hai. Rút tay khỏi vùng cảm biến giữa hai cử chỉ; ghi source=gesture.',
'Mở Web từ laptop đã allowlist, nhập token local; thử ON/OFF và Auto/Manual đèn. Không chụp token. Kiểm tra source=web.',
'Thử PIR ở Auto; quan sát GPIO4 HIGH ổn định khoảng 800ms mới xác nhận, LOW khoảng 3s thì tắt đèn theo code hiện tại. Không coi PIR là phép nhận dạng người.',
'Đối chiếu command_id → command_executed → state; ghi quan sát vật lý riêng. Không dùng PUBACK đơn lẻ để đóng bài thử.'
])
code(r'''.\.venv\Scripts\python.exe scripts/esp32_command.py `
  set_fan on --fan 1 --execute
.\.venv\Scripts\python.exe scripts/esp32_command.py `
  set_fan off --fan 1 --execute
.\.venv\Scripts\python.exe scripts/show_events.py `
  --device esp32-s3-01 --last 20''')
h('Phát hiện và xử lý')
p('Baseline đạt khi các lệnh hợp lệ có bằng chứng thực thi và đúng nguồn, heartbeat tiếp tục, không phát sinh cảnh báo ACL/rate/integrity. Nếu command_executed thiếu nhưng PUBACK có, xem exception tác vụ messages ở Thonny, không vội kết luận mạng hỏng. Nếu thời gian lệch +7 giờ, kiểm tra Thonny local_rtc trước.')
h('Hoàn tất')
p('Đưa hai quạt OFF, đèn Auto theo cấu hình ban đầu. Lưu event trước/sau và checklist quan sát. Kết quả SC01 là mẫu đối chứng cho các kịch bản tiếp theo, không phải một cuộc tấn công.')

page('7 SC02 Publish MQTT trái phép')
p('Giả thuyết: một tài khoản test có quyền đăng nhập nhưng không có quyền publish lệnh thử gửi vào lab/devices/esp32-s3-01/commands. Đây là thử vượt quyền topic, không phải thử đoán mật khẩu. Đã có TLS/ACL test; cảnh báo Wazuh và playbook chưa triển khai.')
h('Thực hiện từng bước')
steps([
'Dùng đúng lab-denied-test; giữ ACL hiện tại và board ở OFF. Xác minh heartbeat của board để chứng minh board đang hoạt động khi bị thử.',
'Chạy duy nhất test TLS authenticated publish and ACL deny bên dưới. Test gửi một bản tin vào topic test được phép làm đối chứng, rồi một bản tin vào topic commands bị cấm.',
'Ghi reason code PUBACK 135 (Not authorized) với MQTT 5 của test client; kiểm tra broker có Denied PUBLISH và đúng username/topic.',
'Đọc collector event mqtt_publish_denied. Đối chiếu payload.actor_id=lab-denied-test và topic bảo vệ. Không mong có device command_rejected: broker đã chặn trước khi tới board.',
'Khi Wazuh đã triển khai, rule 110201 nhận event này, tạo alert level 7; lặp có kiểm soát ba lần trong 60s chỉ khi cần thử rule tương quan.',
'SOAR tạo incident trạng thái blocked_attempt, lưu bằng chứng và kiểm tra ACL. Không sửa firmware hoặc khóa toàn bộ broker vì một publish đã bị chặn.'
])
code(r'''$env:MQTT_TLS_TEST_HOST = '10.33.162.2'
.\.venv\Scripts\python.exe -m pytest `
  tests/test_mqtt_tls.py::test_tls_authenticated_publish_and_acl_deny -q
.\.venv\Scripts\python.exe scripts/show_events.py `
  --event-type mqtt_publish_denied --last 10''')
h('Nhận diện và quyết định')
p('Xếp loại attempted unauthorized publish khi ACL deny đúng actor/topic. Nếu có command_executed trong cùng thời gian, phải tìm correlation và session: có thể là người dùng hợp lệ đang điều khiển. Không gán sự kiện đó cho bản tin bị deny chỉ vì gần thời gian. Nếu thực sự lọt quyền, dừng demo, cô lập identity test và điều tra cấu hình ACL.')
h('Playbook PB01 và tiêu chí đạt')
p('PB01: xác minh nguồn log → lấy actor từ broker → gom cảnh báo theo actor/topic/60s → kiểm tra allowlist tài khoản lab → đề xuất hạn chế nếu tái diễn → chờ duyệt nếu thay đổi quyền → kiểm chứng và rollback. Đạt khi denied publish có bằng chứng broker/collector, board không thực thi, client hợp lệ vẫn chạy. Không cần rollback ACL nếu không hề đổi ACL. [S5]')

page('8 SC03 Tần suất lệnh bất thường')
p('Mục tiêu: tài khoản lab-rate-test phát 25 yêu cầu OFF cho plug-01 với tốc độ 5 request/giây, kéo dài khoảng 5 giây. Đây là mô phỏng lạm dụng lệnh có giới hạn, không phải flood/DoS. Không gửi chuỗi bật/tắt nhanh tới quạt vật lý.')
h('Điều kiện bắt buộc trước khi chạy')
p('Gateway hiện tại chỉ nhận lab/requests/node-red/esp32-s3-01, nên SC03 chưa chạy end-to-end được. Phải bổ sung route lab/requests/lab-rate-test/plug-01, actor lấy từ topic đã ACL; request logger, sliding-window counter theo actor và chính sách chặn tạm. Không dùng identity command-gateway làm kẻ tấn công vì sẽ bỏ qua lớp kiểm soát cần thử.')
h('Thực hiện từng bước sau khi bổ sung')
steps([
'Chụp state plug-01, kiểm tra simulator normal và collector khỏe. Tạo run_id riêng; cấp command_id khác nhau cho mỗi request để không bị nhầm với replay.',
'Gửi 5 yêu cầu OFF ở 1 request/giây làm đối chứng; phải được chấp nhận và không cảnh báo.',
'Đợi hết cửa sổ 10s. Phát đúng 25 request OFF, mỗi 200ms một bản tin, QoS1, retain=false; tự dừng khi đủ 25 hoặc hết 6s.',
'Gateway đếm trước khi forward: 20 request đầu trong cửa sổ được xét tiếp; request thứ 21 trở đi bị chặn. Log command_rate_exceeded chứa actor_id, target, count, window_seconds và run_id.',
'Wazuh nhận structured event, tạo rule 110203 level 10. Analyst kiểm tra lịch bảo trì, request IDs và xác nhận đó là actor test, không phải burst retry hoặc QoS redelivery.',
'SOAR PB02 đề xuất khóa luồng request của lab-rate-test trong 60s; người vận hành duyệt. Thử thêm một request của actor này bị từ chối và một request hợp lệ từ identity khác vẫn chạy.',
'Khôi phục theo approval/expiry policy; gửi một request tốc độ thấp để xác nhận phục hồi. Lưu before/after policy và timeline.'
])
h('Tiêu chí đạt và cảnh báo giả')
p('Đạt khi giới hạn chỉ tác động actor test, alert có số lượng và cửa sổ đúng, không forward request bị chặn, client khác hoạt động, rollback xác nhận được. Không lấy network packets/s làm commands/s. Nếu collector mất kết nối hoặc đồng hồ không đồng bộ, báo lỗi chất lượng bằng chứng thay vì kết luận đã chặn thành công.')
p('Ngưỡng 20/10s ở gateway ESP32 hiện có chưa phải detector SC03 hoàn chỉnh: bộ đếm hiện chưa tách nhiều actor và log rejection chưa nêu rate reason riêng. Cần sửa các điểm này trước khi demo.')

page('9 SC04 Thiết bị offline và khôi phục')
p('Mục tiêu: phân biệt availability incident với tấn công. Dùng smoke-01 mô phỏng, không ngắt Wi-Fi của người dùng. Collector đã có timeout mặc định 35s; Wazuh availability rule là đề xuất.')
h('Thực hiện từng bước')
steps([
'Xác nhận smoke-01 ONLINE với heartbeat mới, collector nối broker liên tục và đã qua thời gian ổn định ít nhất 35s.',
'Ghi trạng thái container. Dừng riêng container smoke bằng docker stop. Đây là nhánh shutdown có chủ đích; runtime có thể publish OFFLINE trước khi ngắt, không gọi đó là LWT nếu chưa có bằng chứng.',
'Giữ broker, collector và các device khác chạy. Đọc availability OFFLINE hoặc device_timeout; thời gian thu phải sau lúc dừng. Nếu OFFLINE đã được nhận, collector có thể không phát thêm timeout, đây là tránh báo trùng.',
'Với nhánh heartbeat timeout, cần fixture làm im lặng mọi live message mà vẫn giữ session; offline mode hiện tại phải kiểm tra hành vi trước khi dùng. Với nhánh LWT, dùng ngắt tiến trình test không graceful trong một lần riêng và lưu broker log.',
'Wazuh tạo alert level 5, classification=availability. SOAR PB03 chỉ tạo incident, thu tình trạng broker/container và yêu cầu kiểm tra; không revoke identity.',
'Bật lại container; chờ ONLINE và ít nhất 3 heartbeat mới. Nối recovery event vào incident cũ, không tạo incident tấn công mới.'
])
code('''docker stop hybrid-iot-security-smoke-1
# Observe OFFLINE or timeout, then recover the same container.
docker start hybrid-iot-security-smoke-1''')
code(r'''.\.venv\Scripts\python.exe scripts/show_events.py `
  --device smoke-01 --last 20''')
h('Nhận diện và tương quan')
p('Một device mất còn các device khác sống: kiểm tra runtime/nguồn cấp/session riêng. Tất cả device cùng mất và broker/collector lỗi: ưu tiên sự cố hạ tầng chung. Không dùng retained ONLINE cũ làm bằng chứng phục hồi. Collector chỉ suy ra timeout khi chính nó đang nối broker và đã qua khoảng bảo vệ sau reconnect.')
h('Rollback và bằng chứng')
p('Start đúng container đã stop, không docker compose down và không xóa volume. Lưu trạng thái container, heartbeat cuối, OFFLINE/timeout, heartbeat phục hồi. Nếu cần restart bằng SOAR, action chỉ được phép với smoke-01 theo approval; không dùng tên container lấy nguyên từ alert text.')

page('10 SC05 Dữ liệu bất thường và giả mạo danh tính')
p('Mục tiêu: phát hiện giá trị vô lý và dữ liệu tự khai danh tính. Mọi phép đo trong kịch bản này là simulated=true. Giá trị sai có thể do fault simulator, lỗi cảm biến hoặc injection; chỉ bất thường chưa chứng minh bị chiếm quyền.')
h('Thực hiện từng bước với công cụ hiện có')
steps([
'Lưu 5 mẫu temperature-01 bình thường. Tạm dừng command-gateway service vì simulator_control.py dùng cùng identity; thực hiện trong khối try/finally để khôi phục.',
'Đặt mode unrealistic; lấy ít nhất 3 mẫu. Model hiện phát temperature_c=180 và humidity_percent=145; collector phải tạo telemetry_integrity_anomaly với reasons tương ứng.',
'Chuyển mode spoofed trong một lần riêng. Payload có claimed_device_id giả nhưng identity nguồn vẫn phải là temperature-01 theo namespace ACL. Không coi trường tự khai là định danh được xác thực.',
'Khôi phục normal, kiểm tra 3 mẫu hợp lệ. Sau đó có thể thử plug-01 inconsistent: state OFF nhưng power_w>5 trong 3 mẫu liên tiếp; lấy tối thiểu 4 mẫu để kiểm tra điều kiện ngưỡng.',
'Wazuh rule 110205 tạo integrity alert, kèm evidence_event_id và recent_event_ids. Analyst so sánh lịch sử, lỗi schema, cấu hình đơn vị và tương quan sự kiện khác trước khi gắn nhãn attack.',
'SOAR PB04 đánh dấu dữ liệu nghi ngờ và giữ raw evidence; không tự tắt quạt hoặc bỏ qua smoke alarm dựa trên suy luận AI.'
])
code(r'''docker stop hybrid-iot-security-command-gateway-1
try {
  .\.venv\Scripts\python.exe scripts/simulator_control.py `
    temperature-01 set_mode unrealistic
  Start-Sleep -Seconds 20
} finally {
  .\.venv\Scripts\python.exe scripts/simulator_control.py `
    temperature-01 set_mode normal
  docker start hybrid-iot-security-command-gateway-1
}''')
h('Tiêu chí đạt')
p('Alert đúng device, có mẫu nguồn và lịch sử, nhãn anomaly_not_confirmed_attack, dữ liệu simulator không bị mô tả là đo thật. Chỉ khi có thêm bằng chứng actor trái phép hoặc thay đổi không được duyệt mới nâng thành suspected compromise. Nếu đổi mode normal thất bại, ghi rollback_failed và sửa trước khi chạy kịch bản tiếp theo.')

page('11 Biến thể cho năm thiết bị mô phỏng')
p('Các mode sau đã có trong model; detection bổ sung ngoài range/inconsistency phải được viết và kiểm thử ở Phase 6. Dùng simulator_control.py với set_mode; dừng gateway trước và phục hồi sau như SC05 để tránh trùng identity.')
table(['Device và mode','Dấu hiệu','Phân loại và phản ứng'],[
('temperature-01\nhigh_temperature','60 đến 75 °C, vẫn trong plausible range [-40,85].','Operational high temperature; cần rule riêng >60 °C trong 3 mẫu. Không kỳ vọng rule integrity hiện tại báo.'),
('door-01\nunauthorized_open','unauthorized_open_attempt, result denied; cửa vẫn CLOSED.','Thử mở bị từ chối, không ghi “cửa đã bị mở”. Điều tra actor nếu có nguồn đáng tin.'),
('door-01\nrapid_changes','door_state_change theo chu kỳ gửi.','Đề xuất ≥6 lần/30s; kiểm tra debounce và lịch thử trước khi cảnh báo.'),
('motion-01\nnighttime','motion=true, simulated_local_hour=2, expected_occupied=false.','Activity anomaly; giờ đêm này là trường mô phỏng, không đổi UTC hệ thống.'),
('motion-01\nfrequent','Motion event ở mỗi chu kỳ gửi.','Đề xuất ≥6 lần/30s, phụ thuộc interval. Không coi chu kỳ 5s là packet flood.'),
('plug-01\nabnormal_energy','18 A và công suất ước tính từ V×I.','Operational energy anomaly; ngưỡng demo >10 A trong 3 mẫu, không phải rating tải thật.'),
('plug-01\ninconsistent','OFF nhưng dòng 2.5 A và power cao.','Integrity anomaly sau 3 mẫu; không tự thao tác tải điện thực.'),
('smoke-01\nalarm hoặc offline','smoke_alarm hoặc mất báo cáo theo runtime.','Safety simulation hoặc availability; không tự mute cảm biến hay kết luận có cháy thật.')],[1.75,2.15,3.0])
h('Chuỗi thử bổ sung')
p('Mỗi mode: 30s normal → bật một fault → giữ đủ số mẫu quy định → ghi cảnh báo → quay normal → xác nhận phục hồi. Không bật đồng thời nhiều fault khi đang kiểm tra một rule. Để demo tương quan, tạo một lần chạy riêng có run_id và thứ tự rõ.')

page('12 SC06 Incident có hỗ trợ AI')
p('SC06 kiểm chứng quy trình ứng phó, không phải một vector tấn công mới. Điều kiện: Wazuh đã ingest thực; SOAR có nguồn alert xác thực, kho incident, policy engine, approval và audit. Nếu thiếu, chỉ demo bằng fixture có nhãn và không gọi đó là SIEM integration thành công.')
h('Thực hiện từng bước')
steps([
'Kích hoạt SC03 hoặc SC02 để tạo alert có rule_id đã đăng ký. Lưu bản alert nguyên gốc cùng hash và event IDs; từ chối dữ liệu gửi từ endpoint không xác thực.',
'SOAR kiểm tra schema, timestamp, rule allowlist và dedup. Tạo incident_id; trạng thái NEW → TRIAGED. Actor chưa xác minh thì chuyển NEEDS_EVIDENCE.',
'Thu tối đa 20 sự kiện device gần nhất, các broker denials trong 60s, flow liên quan nếu có, rule version và tình trạng hệ thống. Không đưa mật khẩu/token/raw config vào context AI.',
'AI hoặc fallback xác định tóm tắt, giả thuyết, evidence_refs, uncertainty và recommended_action. Nếu chỉ có offline, kết luận availability, không tự gán compromised.',
'Policy engine tự đánh giá hành động allowlist. Với disable identity hoặc restart container, đặt AWAITING_APPROVAL; bản đề xuất ghi mục tiêu, tác động, timeout và rollback.',
'Analyst phê duyệt đúng incident/action/target trong thời hạn. Executor kiểm tra lại precondition trước khi thực hiện; chống dùng approval của incident khác.',
'Ghi kết quả kiểm chứng sau action: actor test bị hạn chế, client hợp lệ còn chạy. Khi được phép phục hồi, rollback đúng phiên bản cấu hình và thử lại một lệnh hợp lệ.',
'Đóng incident khi có outcome và đủ bằng chứng. Nếu executor thất bại, FAILED hoặc ROLLBACK_FAILED, không ghi “contained” chỉ vì đã gửi API.'
])
h('Kết quả đầu ra đề xuất')
code('''{
  "summary": "Repeated protected-topic publish attempts were denied",
  "suspected_cause": "Misconfigured or unauthorized lab client",
  "evidence_refs": ["event-001", "event-002"],
  "confidence": "medium",
  "uncertainty": ["No evidence of successful device execution"],
  "recommended_action": "review_lab_identity"
}''')
p('AI không quyết định approval và không tạo shell command được thực thi. Fallback dựa rule mapping hoạt động offline, không cần API trả phí. Xử lý alert text như dữ liệu không đáng tin, kể cả khi nó chứa câu yêu cầu bỏ qua policy. [S8][S9]')

page('13 SC07 Lệnh sai hết hạn và gửi lặp')
p('Tình trạng: bốn ca đã đạt trên ESP32 thật ngày 30 tháng 10 năm 2026. Đây là thử bảo vệ ứng dụng bằng identity gateway được người vận hành kiểm soát, không phải bằng chứng một kẻ tấn công không có credential có thể vượt ACL.')
h('Thực hiện từng bước')
steps([
'Xác nhận board ONLINE, timestamp gần UTC, quạt ở trạng thái an toàn. Script tự kiểm tra heartbeat mới và chênh thời gian; không đạt thì không gửi.',
'Chạy scripts/test_esp32_negative.py --execute. Script tạm dừng gateway để dùng đúng identity mà không tranh session và khôi phục trong finally.',
'Ca đối chứng: set_fan fan=1 on=false, đúng boot_id/actor_id, command_id mới, TTL15s. Cần command_executed và fan_control cùng correlation.',
'Ca lặp: gửi lại cùng command_id đang còn hiệu lực. Cần command_duplicate và không có lần fan_control/command_executed mới trong cửa sổ quan sát.',
'Ca sai kiểu: on="off" thay vì boolean false. Cần command_rejected; không đổi đầu ra.',
'Ca hết hạn: issued_at_epoch lùi 120s, TTL15s. Cần command_rejected; không đổi đầu ra.',
'Xác minh gateway đã chạy lại và heartbeat tiếp tục. Giữ JSON kết quả cùng NDJSON sự kiện; không lặp test tốc độ cao.'
])
code(r'''.\.venv\Scripts\python.exe scripts/test_esp32_negative.py
.\.venv\Scripts\python.exe scripts/test_esp32_negative.py --execute''')
h('Giới hạn cần trình bày khi bảo vệ')
p('Rejection hiện không giữ command_id của request bị bác, chỉ có mã event do board sinh. Script đối chiếu theo cửa sổ tuần tự, cùng boot_id, source=mqtt và không có lệnh khác; mức quy kết yếu hơn exact correlation của valid/duplicate. Cần bổ sung request hash hoặc ID đã lọc và reason riêng trong phiên bản tiếp theo.')
p('Replay cache giữ 128 ID trong RAM và phụ thuộc boot_id; không bảo đảm chống replay vô hạn. Lệnh retained chưa được thử thật. Không tự publish retained vào topic điều khiển để “thử thêm”: nó có thể tồn tại sau khi bài thử kết thúc. Từ chối một request không được biến thành cảnh báo nghiêm trọng nếu chỉ do thao tác hợp lệ bị trễ.')

page('14 SC08 Truy cập Web không được phép')
p('Mục tiêu: xác minh token/IP boundary của Web ESP32 mà không thay đổi đầu ra. Đây là kịch bản bổ sung. Code trả 403 cho token/IP sai và chỉ cho phép POST ở các endpoint điều khiển; host tests đã có nhưng chưa ghi nhận đầy đủ bài thử HTTP trên board.')
h('Thực hiện từng bước')
steps([
'Ghi fans OFF và IP laptop đã allowlist. Mở Web bằng token đúng làm đối chứng; không chụp token hoặc lưu nó vào transcript.',
'Gửi một GET /status không có X-Control-Token. Kỳ vọng HTTP403. Gửi lần thứ hai với token cố ý sai; không dùng thử nhiều token.',
'Với token đúng, gửi GET vào endpoint điều khiển OFF thay vì POST. Kỳ vọng405; không dùng endpoint ON để kiểm thử phương thức.',
'Đối chiếu state qua phiên hợp lệ và quan sát quạt; output không đổi. Nếu cần kiểm tra IP không allowlist, dùng máy lab thứ hai đã được phép, không sửa firewall toàn mạng.',
'Ghi status code, thời gian và endpoint; loại bỏ token/cookie. Hiện các lần Web từ chối chưa có luồng security log hoàn chỉnh tới collector; bổ sung web_auth_denied trước khi viết Wazuh rule.',
'Sau khi có log, đề xuất ≥3 deny/60s theo IP quan sát được, level7. Analyst phân biệt token gõ sai với hành vi lặp; không chặn IP laptop quản trị chỉ do một403.'
])
code('''# PowerShell, read-only requests; no credential in command history.
curl.exe -i --max-time 5 http://10.33.162.27/status
curl.exe -i --max-time 5 -H "X-Control-Token: invalid-lab-token" \\
  http://10.33.162.27/status'''.replace(' \\\n',' `\n'))
h('Playbook PB05')
p('Thu request metadata → xác minh lỗi không phải IP thay đổi do DHCP → thông báo người vận hành → xoay Web token nếu nghi lộ → cập nhật bản local và board thủ công → kiểm thử token mới. Thay token hoặc allowlist cần approval và cách khôi phục; không tự upload firmware.')
h('Giới hạn bảo vệ')
p('Web hiện là HTTP không mã hóa. Token có thể bị quan sát trên mạng không tin cậy; IP allowlist không thay thế xác thực mạnh. Chỉ dùng mạng lab, không expose port80 ra Internet. Không coi “không đoán được token” là bằng chứng chống nghe lén.')

page('15 Tích hợp Wazuh và kiểm tra rule')
p('Quy trình đề xuất cho Phase 6. Wazuh đọc log ở filesystem mà agent/manager truy cập được; không giả định Windows agent đọc được đường dẫn /data trong container. Chọn một cầu nối log có rotation/checkpoint hoặc agent tại VM chứa dữ liệu. [S6][S7]')
steps([
'Đưa events.ndjson, broker normalized events, Suricata eve.json và SOAR audit sang đường dẫn đọc được của agent bằng bind mount hoặc forwarder giới hạn quyền. Không đưa Docker socket toàn quyền vào SOAR chỉ để đọc log.',
'Cấu hình localfile log_format=json cho JSONL; kiểm tra một dòng hoàn chỉnh, không pretty-print nhiều dòng. Giữ raw broker log riêng nếu cần điều tra parser.',
'Chạy wazuh-logtest với từng event mẫu; kiểm tra decoder và đúng field name. Với JSON lồng nhau, xác minh payload.actor_id thật sự xuất hiện trước khi dùng same_field.',
'Tạo rule trong dải custom không xung đột. Không sửa trực tiếp ruleset mặc định. Kiểm tra cả ca match, không match, thiếu trường, duplicate và thời điểm sát ngưỡng.',
'Thử rule đếm trong cùng phiên logtest và sau đó qua ingestion thật. Kiểm tra N−1, N và N+1 sự kiện cùng actor; actor khác không được cộng nhầm. Không suy diễn threshold chỉ từ firedtimes.',
'Sau khi deploy, tạo sự kiện lab mới; yêu cầu alert xuất hiện trong alerts.json và dashboard. Test logtest thành công chưa chứng minh ingestion thành công.'
])
h('Ví dụ cấu hình trên agent Linux sau khi có file')
code('''<localfile>
  <location>/var/log/hybrid-iot/events.ndjson</location>
  <log_format>json</log_format>
</localfile>''')
h('Ví dụ rule đơn chưa được triển khai')
code('''<group name="hybrid_iot,">
  <rule id="110201" level="7">
    <decoded_as>json</decoded_as>
    <field name="source">^mosquitto$</field>
    <field name="event_type">^mqtt_publish_denied$</field>
    <field name="payload.topic" type="pcre2">^lab/devices/[^/]+/commands$</field>
    <description>Protected MQTT command publish denied</description>
  </rule>
</group>''')
p('Rule này bắt một deny vào commands. Rule đếm dùng if_matched_sid + same_field payload.actor_id và cửa sổ60s là bước riêng; phải hiệu chuẩn số lần kích hoạt trên version thực tế. Trường actor rỗng không được đưa vào playbook khóa tài khoản. [S6][S7]')

page('16 Playbook xử lý và quyền phê duyệt')
p('SOAR xử lý alert đã xác thực theo state machine: NEW → TRIAGED → AWAITING_APPROVAL → EXECUTING → CONTAINED → RECOVERY_PENDING → RECOVERED → CLOSED. Nhánh lỗi có FAILED và ROLLBACK_FAILED; dry-run chỉ ghi đề xuất, không được ghi CONTAINED.')
table(['Playbook','Tự động không gây gián đoạn','Cần phê duyệt'],[
('PB01 ACL violation','Tạo incident, gom deny, thu ACL version và bằng chứng actor.','Revoke account hoặc đổi ACL.'),
('PB02 Rate abuse','Đánh giá ngưỡng; áp rate limit đã được cấu hình và phê duyệt từ trước.','Thêm actor vào deny policy mới; disable identity.'),
('PB03 Availability','Kiểm tra heartbeat, broker, collector; thông báo trong dashboard.','Restart container hoặc thay cấu hình mạng.'),
('PB04 Integrity','Đánh dấu dữ liệu nghi ngờ, lấy lịch sử và yêu cầu xác minh.','Cô lập nguồn dữ liệu khỏi automation đang hoạt động.'),
('PB05 Web access','Thu metadata đã lọc, yêu cầu xác minh token/IP.','Xoay token, đổi allowlist hoặc cập nhật board.')],[1.2,2.85,2.85])
h('Hợp đồng action')
p('Mỗi action cần incident_id, action_id, action_type, target_identity, reason, evidence_refs, policy_version, approved_by, approved_at, expires_at, idempotency_key và rollback_plan. Khóa idempotency theo incident/action/target để alert trùng không chạy action nhiều lần. Không nhận shell string, đường dẫn tùy ý hoặc tên container từ AI.')
h('Điều kiện chạy')
steps([
'Xác minh rule_id và nguồn alert nằm allowlist; actor có bằng chứng từ broker/topic, thuộc tài khoản test được phép.',
'Kiểm tra approval đúng action/target, còn hạn và cấu hình chưa đổi kể từ lúc duyệt. Hết hạn hoặc target ngoài allowlist thì từ chối.',
'Ghi snapshot/hash cấu hình trước, dự kiến thay đổi và rollback. Chạy adapter cố định với timeout 10s; lỗi thì dừng, không retry vô hạn.',
'Kiểm chứng hậu điều kiện bằng thử từ actor bị hạn chế và identity đối chứng. Ghi stdout đã lọc hoặc response code, không lưu credential.',
'Rollback khi có approval/expiry policy đã duyệt; nếu config version không khớp thì chờ analyst, không ghi đè thay đổi mới.'
])
p('Wazuh Active Response có thể gọi script theo alert và hỗ trợ phản ứng có thời hạn; lớp approval/idempotency/allowlist ở đây là thiết kế bổ sung của dự án, không được mặc định Wazuh cung cấp đầy đủ. [S8]')

page('17 Cô lập identity và hoàn tác từng bước')
h('Phương án phù hợp hiện trạng')
p('Ưu tiên policy tại gateway để chặn request của lab-rate-test và vẫn giữ telemetry. Điều kiện: mọi lệnh của actor này phải đi qua gateway và broker ACL không cho publish trực tiếp commands. Chưa triển khai policy này; không tuyên bố thu hồi tài khoản chỉ bằng ghi một JSON audit.')
steps([
'Trước thay đổi: xác minh actor thuộc {lab-rate-test, lab-denied-test}; không áp chính sách test lên collector, command-gateway, node-red hoặc ESP32.',
'Lưu policy version, target, thời hạn60s và bản rollback. Đề xuất deny requests cho một actor, ghi approval của người vận hành.',
'Ghi policy mới atomically, gateway reload và trả policy_version đã áp dụng. Nếu gateway không xác nhận, đánh dấu failed và không tiếp tục.',
'Kiểm chứng: request actor test bị policy_denied; request identity khác vẫn được xử lý. Ghi thời gian hiệu lực và bằng chứng.',
'Đến thời điểm hết hạn hoặc sau duyệt phục hồi, gỡ đúng entry thuộc incident này. Không xóa deny do incident khác tạo.',
'Xác nhận version mới và một request OFF tốc độ thấp được thực thi. Lưu rollback outcome; đóng incident sau khi analyst duyệt bằng chứng.'
])
h('Nếu cần thu hồi ngay tại Mosquitto')
p('Dynamic Security là phương án tương lai: disable client có thể ngắt client đang nối và ngăn nối lại; enable phục hồi quyền theo role còn hiệu lực. Plugin không bật mặc định và chưa được dùng trong broker hiện tại. Cần một phase chuyển đổi riêng với tài khoản admin ít quyền và backup. [S10]')
p('Broker hiện dùng password_file/ACL được wrapper sao chép vào /tmp/broker-auth khi khởi động. Chỉnh file host rồi SIGHUP không mặc nhiên cập nhật bản copy đang dùng. Chỉ đổi password cũng không đủ chứng minh session cũ đã bị loại. Nếu chọn ACL tĩnh, cần cơ chế cập nhật bản runtime có kiểm chứng và phê duyệt tác động; tránh restart broker chung để khóa một actor.')
h('Rollback thất bại')
p('Giữ incident mở, dừng các hành động tiếp theo, báo người vận hành và lưu lỗi. Không “chữa” bằng tắt authentication, allow_anonymous=true hoặc mở wildcard write. Quyền hạn chế tạm không được tự biến thành thay đổi vĩnh viễn không có owner.')

page('18 Phân tích AI và mẫu incident')
h('Fallback không cần dịch vụ trả phí')
p('Dùng bảng rule_id → mẫu diễn giải: ACL deny = hành vi bị chặn; rate = nghi lạm dụng hoặc client lỗi; offline = availability; integrity = dữ liệu bất thường. Độ tin cậy là đánh giá định tính dựa bằng chứng, không bịa phần trăm xác suất. Nếu thiếu actor hoặc history, trả insufficient_evidence.')
h('Bảo vệ ranh giới AI')
p('Chỉ cung cấp JSON đã kiểm tra, giới hạn20 sự kiện/incident và độ dài từng trường. Không đưa credentials, nội dung file cấu hình hoặc payload không cần thiết. Đánh dấu mọi text từ device là untrusted. AI không có Docker socket, shell, broker-admin credential hoặc quyền approve. Output phải qua JSON schema; action ngoài enum bị loại.')
h('Mẫu incident đề xuất')
code('''{
  "incident_id": "INC-LAB-0001",
  "scenario_id": "SC03",
  "classification": "suspected_command_abuse",
  "status": "AWAITING_APPROVAL",
  "actor_id": "lab-rate-test",
  "target_device_id": "plug-01",
  "rule_id": "110203",
  "evidence_refs": ["event-a", "event-b"],
  "proposed_action": "deny_gateway_requests",
  "duration_seconds": 60,
  "approved_by": null,
  "executed_at": null,
  "rollback_status": "not_started"
}''')
h('Mẫu timeline phải có')
p('T0 request đầu → T1 detector đủ ngưỡng → T2 Wazuh alert → T3 incident tạo → T4 analyst duyệt → T5 action bắt đầu → T6 hậu điều kiện đạt → T7 phục hồi được duyệt → T8 rollback đạt → T9 đóng. Mỗi mốc có UTC, actor thực hiện và evidence reference; mốc chưa xảy ra để null, không điền thời gian dự kiến như kết quả thật.')
p('Hướng quản trị vòng đời incident và cải tiến sau sự cố tham chiếu NIST SP800-61r3; các action và ngưỡng trong tài liệu là thiết kế cụ thể của lab, không phải yêu cầu nguyên văn từ NIST. [S9]')

page('19 Trình tự demo và tiêu chí nghiệm thu')
table(['Thứ tự','Thao tác','Bằng chứng để chuyển bước'],[
('1','Preflight và SC01, khoảng 3 phút.','Heartbeat, UTC, source và ON/OFF có correlation + quan sát vật lý.'),
('2','SC02 một publish bị cấm, khoảng 2 phút.','PUBACK deny, broker log, normalized event; Wazuh alert nếu đã deploy.'),
('3','SC07 bốn ca âm tính, khoảng 2 phút.','JSON results 4/4, sự kiện từ chối/lặp, gateway phục hồi.'),
('4','SC04 dừng smoke rồi start, khoảng 2 phút.','OFFLINE/timeout và ONLINE mới; không nhãn attack vô căn cứ.'),
('5','SC05 unrealistic rồi normal, khoảng 2 phút.','Mẫu bất thường, history IDs, recovery về normal.'),
('6','SC03 sau khi đủ thành phần, khoảng 3 phút.','25 request có giới hạn, rate event, actor test bị hạn chế, client khác còn chạy.'),
('7','SC06 dùng incident vừa có, khoảng 3 phút.','AI/fallback, approval, audit action, rollback, timeline.')],[.65,2.7,3.55])
h('Gói bằng chứng cho mỗi lần chạy')
p('Thư mục theo run_id gồm manifest.json, parameters.json đã bỏ secret, events.ndjson, broker excerpt, alert.json, incident.json, action-audit.ndjson, PCAP/EVE nếu thật sự có, ảnh dashboard và SHA256SUMS. Ghi phiên bản code/config, start/end UTC, operator và outcome PASS/FAIL/NOT_RUN. Mọi fixture đặt fixture=true trong manifest và tên file chứa fixture.')
h('Đo thời gian và kiểm tra tính đúng')
p('T_detect = alert_time − thời điểm sự kiện đủ điều kiện; T_contain = containment_verified − approval_time; T_recover = recovery_verified − recovery_approval. Mục tiêu demo đề xuất: cảnh báo trong 10s sau khi đủ bằng chứng, xử lý trong 10s sau approval, timeout device theo 35s cộng độ trễ ingest. Đây là mục tiêu, chưa phải kết quả đo.')
p('Với SC03, kiểm tra riêng không ảnh hưởng client hợp lệ. Với SC05, xác nhận không báo sai baseline. Với SC04, kiểm tra collector/broker outage không tạo hàng loạt cáo buộc device attack. Với SC06, thử lại alert trùng để kiểm tra idempotency và thử approval hết hạn để đảm bảo bị chặn.')
h('Kết thúc buổi')
p('Dừng generator, trả mọi simulator về normal, start lại container đã stop, phục hồi policy đúng version, đưa quạt OFF và kiểm tra heartbeat. Không xóa log/volume để “làm sạch” trước khi chốt evidence. Viết tồn đọng và điều kiện chạy lần tiếp theo.')

page('20 Ma trận bằng chứng và việc cần bổ sung')
table(['Hạng mục','Bằng chứng hoặc việc còn thiếu'],[
('MQTT vật lý','docs/examples/phase-4-command-success.ndjson; phase-4-fan-command-events.ndjson. Người dùng xác nhận hai quạt thực tế.'),
('Recovery broker','docs/examples/phase-4-broker-recovery.ndjson; cùng boot_id sau nối lại; ghi nhận dropped_events=25.'),
('Negative test','docs/examples/phase-4-negative-results.json và phase-4-negative-events.ndjson; 4/4 đạt.'),
('Host tests','tests/test_esp32_integration.py: 47 ca đạt sau sửa ASCII validator. Không thay thế test mọi API MicroPython.'),
('Capture mạng','Chưa có PCAP đã kiểm chứng cho Suricata. Cần chứng minh interface và hai chiều flow.'),
('SIEM','Chưa có ingestion/alert Wazuh chạy thật. Cần connector logs, rule, logtest và alert dashboard.'),
('Rate và SOAR','Cần gateway route lab-rate-test/plug-01, log request/rate reason, counter theo actor, approval, audit, rollback và action adapter.'),
('Web và replay','Cần Web denial telemetry; rejection giữ ID/hash đã lọc; test retained và wrong boot bổ sung có kế hoạch.'),
('Wi-Fi outage','NOT_RUN vì tránh làm gián đoạn kết nối làm việc. Không gộp với test broker outage đã đạt.')],[1.3,5.6])
h('Các lỗi thực tế dùng để giải thích khi bảo vệ')
p('str.isalnum không có trên firmware làm tác vụ nhận lệnh dừng trong khi PIR/Web còn chạy: đã thay bằng ASCII allowlist. Thonny local_rtc làm lệch7h: đã chuyển UTC. Gateway từng lỗi với timestamp=null của OFFLINE: đã xử lý. Ba lỗi này cho thấy phải đối chiếu transport ACK, application result và thời gian; không gọi mọi lỗi điều khiển là tấn công.')
h('Tiêu chí cho phép chuyển sang demo đầy đủ')
p('Chỉ tuyên bố hoàn thành chuỗi detect → alert → identify → respond → recover khi có đủ bản tin nguồn, alert SIEM, incident, quyết định policy, approval nếu cần, kết quả thực thi và rollback thật. Thiếu bất kỳ lớp nào thì ghi rõ demo đang ở cấp ứng dụng hoặc fixture, không gán nhãn end-to-end.')

page('21 Nguồn tham khảo kỹ thuật')
p('Tra cứu ngày 30 tháng 10 năm 2026. Các trang current có thể đổi; ghi phiên bản phần mềm thực tế lúc triển khai. Tài liệu Suricata 8.0.2 được dùng để tham khảo cú pháp, không phải xác nhận đã cài phiên bản này.')
refs=[
('S1','Docker Desktop networking','https://docs.docker.com/desktop/features/networking/','Kiến trúc VM, bridge, backend và giới hạn suy luận điểm quan sát.'),
('S2','Suricata 8.0.2 MQTT keywords','https://docs.suricata.io/en/suricata-8.0.2/rules/mqtt-keywords.html','Các trường MQTT parser có thể dùng khi quan sát được MQTT.'),
('S3','Suricata 8.0.2 EVE JSON','https://docs.suricata.io/en/suricata-8.0.2/output/eve/eve-json-output.html','Cấu hình đầu ra alert, flow và protocol metadata.'),
('S4','Suricata 8.0.2 packet capture','https://docs.suricata.io/en/suricata-8.0.2/performance/packet-capture.html','Yêu cầu nhìn thấy hai chiều flow, thứ tự gói và capture drops.'),
('S5','Mosquitto configuration manual','https://mosquitto.org/man/mosquitto-conf-5.html','Authentication, ACL, listeners, TLS và reload cấu hình.'),
('S6','Wazuh rules syntax','https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html','field, if_matched_sid, same_field, frequency và timeframe.'),
('S7','Wazuh testing decoders and rules','https://documentation.wazuh.com/current/user-manual/ruleset/testing.html','wazuh-logtest và xác minh decoder/rule trước ingestion thật.'),
('S8','Wazuh Active Response','https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html','Cơ chế gọi hành động theo cảnh báo; phân biệt với lớp approval tự xây.'),
('S9','NIST SP 800 61 Revision 3','https://csrc.nist.gov/pubs/sp/800/61/r3/final','Khung quản trị chuẩn bị, phát hiện, ứng phó, phục hồi và cải tiến.'),
('S10','Mosquitto Dynamic Security','https://mosquitto.org/documentation/dynamic-security/','Client, role, ACL và disable/enable; plugin không mặc định bật.'),
]
for ident,title,url,desc in refs:
    x=p(f'[{ident}] {title}',True)
    x=p(url);x.paragraph_format.space_after=Pt(2)
    for r in x.runs:r.font.size=Pt(9)
    x=p(desc)
    for r in x.runs:r.font.size=Pt(10)

OUT.parent.mkdir(parents=True,exist_ok=True)
# Remove inherited paragraph borders, including the default title rule.
for tree in (doc.styles.element, doc.element):
    for border in list(tree.iter(qn('w:pBdr'))):
        border.getparent().remove(border)
doc.save(OUT)
print(OUT)
