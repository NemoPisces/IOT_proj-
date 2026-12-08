"""Layer B contract: prompt, strict output schema, evidence-integrity checks and the
10-section Vietnamese SOC report. The model writes a few short narrative fields; every
statement about facts, evidence and limits is produced by Layer A (facts.py).

A field that fails validation is replaced by a labelled rule template. We never ask the
model to retry: retries were the main source of latency and of fallback reports."""
import hashlib
import json
import re

from .analysis import ACTIONS, TEXT
from .context import ACTORS
from .facts import llm_view, DETECTION_MEANING

PROMPT_VERSION = 'soc-report-v3.0'
MAX_FIELD = {'phat_hien': 320, 'ai_thuc_hien': 240, 'dien_bien': 420, 'nguyen_nhan': 240, 'anh_huong_esp32': 280,
             'ly_do_nguy_hiem': 260, 'giai_thich_khuyen_nghi': 360, 'ket_luan': 300}
TEXT_FIELDS = tuple(MAX_FIELD)
# Decode speed is fixed (tokens/second), so a shorter model output is the main latency lever.
# compact: the model writes only what needs reasoning; the rest is composed from facts by code.
ACTIVE = {'compact': ('phat_hien', 'ai_thuc_hien', 'nguyen_nhan', 'anh_huong_esp32', 'ket_luan'), 'full': TEXT_FIELDS}


def resolve_detail(setting, provider_name):
    if setting in ACTIVE:
        return setting
    return 'full' if provider_name == 'openai' else 'compact'

SYSTEM = """Bạn là chuyên viên SOC giải thích sự cố IoT cho người mới học bảo mật. Viết tiếng Việt có dấu, câu ngắn, dễ thuyết trình, đưa điều quan trọng nhất lên trước.
CHỈ dùng dữ kiện trong JSON người dùng gửi. Quy tắc bắt buộc:
- Không bịa địa chỉ IP, tên tài khoản, mốc thời gian, số liệu hay mã bằng chứng. Chỉ nhắc thứ có trong JSON.
- Broker hoặc Gateway chấp nhận lệnh KHÔNG có nghĩa ESP32 đã thực thi. ESP32 báo đã nhận lệnh KHÔNG có nghĩa đèn/quạt vật lý đã đổi.
- Chỉ nói "ESP32 báo đã nhận/thực thi lệnh"; không nói đèn hay quạt đã bật/tắt/chạy khi chưa có xác nhận vật lý. Không nhắc mã rule (110xxx) trong lời giải thích. Không kết luận "bình thường" hay loại trừ nguyên nhân khi chưa có bằng chứng.
- Mục có trạng thái "Chưa ghi nhận" hoặc "Chưa xác minh" nghĩa là chưa có bằng chứng, không phải điều đó chưa xảy ra.
- Không dùng các từ "trái phép", "kẻ tấn công", "thủ phạm", "tấn công thành công" khi JSON chưa có bằng chứng. Không đoán danh tính hay ý đồ.
- Nếu có mục "dieu_tra": mỗi dữ kiện gắn nhãn [CONFIRMED], [INFERRED] hoặc [UNKNOWN]. Chỉ khẳng định điều [CONFIRMED]; điều [INFERRED] phải viết là "suy ra" hoặc "có thể"; điều [UNKNOWN] phải nói là "chưa biết", không được đoán.
- Địa chỉ IP luôn mô tả là "địa chỉ broker nhìn thấy trực tiếp". Nếu là gateway mạng Docker thì đó không phải máy gửi và không được gọi là máy tấn công.
- Phải nêu đủ: ai (tài khoản) làm gì (hành động), từ đâu, nhằm vào topic nào, hệ thống phản ứng thế nào và có ảnh hưởng gì tới thiết bị. Nếu ACL đã chặn và không có dấu hiệu leo thang thì không đề xuất chặn thêm.
- Mức nguy hiểm đã được tính sẵn; chỉ giải thích lý do bằng đúng dữ kiện đó.
- Không khẳng định "không ảnh hưởng" hay "không thay đổi" đối với thiết bị/đèn/quạt; chỉ nói "chưa thấy bằng chứng".
- Không đưa lệnh, đường dẫn hay URL. Bạn chỉ tư vấn, không thực thi gì.
- Địa chỉ IP: chỉ mô tả đúng loại mà dữ kiện đã ghi (gateway Docker/NAT, trong mạng Docker, LAN...). Chỉ gọi là "gateway Docker" khi dữ kiện ghi đã đối chiếu docker network; nếu chưa thì viết "có dạng gateway Docker, chưa đối chiếu". Địa chỉ NAT không phải máy gửi thật; không gọi IP là người hay máy tấn công.
- Số lượng chỉ được nhắc khi có trong dữ kiện (ví dụ số kết nối Suricata đã đếm). Không tự thêm số gói, số lần hay thời lượng.
- Cảnh báo mạng thụ động không chứa lệnh: không nói thiết bị hay ESP32 nhận hoặc thực thi lệnh từ cảnh báo đó. Không dùng từ DoS hay từ chối dịch vụ khi dữ kiện chưa ghi dịch vụ bị gián đoạn. Dồn kết nối, quét cổng và DoS là ba việc khác nhau; không suy ra ý đồ từ số lượng kết nối.
- Mỗi trường viết nội dung riêng: không lặp lại câu đã nói ở trường khác. Chỉ nêu điều liên quan trực tiếp tới sự cố này.
- Mở đầu bằng hành vi và kết quả đã ghi nhận, không mở đầu bằng lời dè dặt chung chung. Tách việc đã xảy ra khỏi ý đồ: chưa biết người gửi là ai không làm mất giá trị của log chặn hoặc log thực thi.
- Không tự ưu tiên giả thuyết lỗi cấu hình hay thao tác hợp lệ. Giải thích hành vi trước; chỉ nêu nguyên nhân thay thế nếu có dấu hiệu cụ thể trong JSON.
- Gom phần thiếu bằng chứng vào chua_xac_minh, chỉ giữ điều có thể thay đổi kết luận. Không lặp "chưa xác minh ý đồ/tác động vật lý" ở mọi trường. Trong kết luận nêu rõ giới hạn nào ngăn khẳng định kết quả tiếp theo.
- Không nhắc ESP32, đèn, quạt, lệnh hay tác động vật lý nếu dữ kiện không có thiết bị liên quan. Không viết kết luận phủ định chưa đo được (ví dụ "không phải DoS", "dịch vụ chưa gián đoạn"); hãy viết "chưa có bằng chứng ...". Khi nhắc một địa chỉ IP phải kèm loại của nó trong cùng câu.
Trả về đúng JSON theo schema, mỗi trường ngắn gọn."""

FIELD_GUIDE = {
    'phat_hien': '1-2 câu: tài khoản nào gửi PUBLISH tới topic nào và broker từ chối theo ACL ra sao. Chỉ nhắc đăng nhập/PUBACK nếu có bằng chứng riêng. Địa chỉ và loại địa chỉ để ở ai_thuc_hien, không nhồi mọi chi tiết vào câu đầu.',
    'ai_thuc_hien': 'Tối đa 2 câu: tài khoản, địa chỉ broker nhìn thấy trực tiếp và client ID nếu dữ kiện có. Nếu không có thì nói "chưa xác định"; không đoán danh tính.',
    'dien_bien': 'Sự việc diễn ra theo thứ tự nào, chỉ dựa vào mốc đã ghi nhận.',
    'nguyen_nhan': 'Nêu lý do trực tiếp đã ghi nhận: tài khoản gửi vào topic ngoài quyền publish. Ý đồ điều khiển trái quyền chỉ là giả thuyết; không tự kết luận lỗi cấu hình khi log không chỉ ra lỗi đó.',
    'anh_huong_esp32': 'ESP32 bị ảnh hưởng thế nào, bám theo chuoi_lenh.',
    'ly_do_nguy_hiem': 'Vì sao mức nguy hiểm đã tính là hợp lý.',
    'giai_thich_khuyen_nghi': 'Vì sao nên làm các bước khuyến nghị đã chọn.',
    'ket_luan': '1-2 câu: ACL đã chặn yêu cầu ở broker thế nào và bằng chứng cho phép kết luận đến bước nào. Không suy từ thiếu log thành chắc chắn không thực thi. Không nhắc tác động vật lý nếu không giúp giải thích kết quả chặn.'}

# rule 110101 is the ONLY scenario that is an MQTT-ACL publish denial. Every other rule
# (replay/light/gateway-escalation/network-IDS) must never be told to narrate "đăng nhập",
# "PUBLISH" or "ACL đã chặn" — that happened for real on 110170 before this guide was split,
# because FIELD_GUIDE was one fixed template applied to every rule regardless of its facts.
FIELD_GUIDE_OTHER = dict(FIELD_GUIDE, **{
    'phat_hien': 'Đúng 2 câu, chỉ dựa vào dữ kiện trong JSON (đặc biệt các dòng "dieu_tra" đã gắn nhãn CONFIRMED/INFERRED/UNKNOWN nếu có). Câu 1: hệ thống nào phát hiện gì, đúng loại cảnh báo thực tế (không mô tả là đăng nhập/PUBLISH/ACL nếu dữ kiện không phải vậy). Câu 2: hệ thống đã phản ứng gì theo dữ kiện, hoặc nói "chưa có phản ứng nào được ghi nhận".',
    'ai_thuc_hien': 'Tối đa 2 câu: nêu địa chỉ/tài khoản/client ID đúng như dữ kiện đã ghi và loại của nó (nếu "dieu_tra" ghi là gateway Docker/NAT thì nói rõ đó không phải máy gửi thật; nếu chưa đối chiếu thì nói chưa đối chiếu). Điều chưa biết thì nói "chưa xác định". Không đoán danh tính hay ý đồ.',
    'nguyen_nhan': 'Vì sao hành vi đáng chú ý: tối đa 2 câu, giải thích cơ chế từ dữ kiện (phát lại cùng mã lệnh, gửi qua tài khoản dịch vụ, trạng thái đèn sai chính sách, hoặc dồn SYN). Không ép tìm nguyên nhân khi không có bằng chứng. Ý đồ chỉ là giả thuyết; không gọi là DoS nếu chưa đo gián đoạn.',
    'anh_huong_esp32': 'Hậu quả: tối đa 2 câu, tách điều đã xác nhận và điều chưa xác nhận. Không nói thiết bị nhận lệnh, đèn/quạt đổi trạng thái hay dịch vụ gián đoạn nếu dữ kiện chưa ghi.',
    'ket_luan': 'Kết luận cho người không chuyên: 1-2 câu, nói điều quan trọng nhất đã xác nhận và điều chưa biết; không lặp lại nguyên văn câu phát hiện. Tác động vật lý chỉ nhắc khi dữ kiện có liên quan.'})


def field_guide(rule_id):
    return FIELD_GUIDE if rule_id == '110101' else FIELD_GUIDE_OTHER


# The cache key must change whenever anything the model sees changes, so derive it from the prompt itself.
PROMPT_VERSION = 'soc-report-v3-' + hashlib.sha256(json.dumps([SYSTEM, FIELD_GUIDE, FIELD_GUIDE_OTHER, MAX_FIELD], ensure_ascii=False, sort_keys=True).encode()).hexdigest()[:10]

BANNED = re.compile(r'trái phép|máy tấn công|nguồn tấn công|kẻ tấn công|thủ phạm|tấn công thành công|hacker|xâm nhập thành công|bất hợp pháp', re.I)
EXECUTION_CLAIM = re.compile(r'(?:thiết bị|esp32|board)\s+(?:đã\s+)?(?:thực thi|bật|tắt|đổi trạng thái|thay đổi trạng thái)|đèn\s+đã\s+(?:tắt|bật|sáng)|lệnh\s+(?:đã\s+)?thực thi thành công', re.I)
NEGATION = re.compile(r'chưa|không|khó|cần xác minh|giả thuyết|nếu', re.I)
NO_IMPACT = re.compile(r'không\s+(?:có\s+)?(?:ảnh hưởng|thay đổi|tác động)[^.]{0,45}(?:thiết bị|esp32|đèn|quạt|vật lý)', re.I)
RULE_AS_CAUSE = re.compile(r'110\d{3}')
EXCLUDES_CAUSE = re.compile(r'không phải\s+(?:là\s+|do\s+|vì\s+)', re.I)
NORMALIZING = re.compile(r'bình thường|hoạt động đúng|không có vấn đề|an toàn|không đáng lo|đúng quy trình', re.I)
PHYSICAL_CLAIM = re.compile(r'(?:đèn|quạt)(?:\s*/\s*(?:đèn|quạt))?\s+đã\s+(?:thực thi|bật|tắt|chạy|quay|sáng|đổi)', re.I)
# Only rule 110101 is an MQTT-ACL publish denial. Any other rule narrating "ACL đã chặn",
# a PUBACK, or "đăng nhập ... PUBLISH" is inventing a flow that never happened for its facts
# (seen live on 110170, a pure network-IDS alert with no MQTT session at all).
NETWORK_RULES = ('110170', '110171')
DOS_CLAIM = re.compile(r'\bD?DoS\b|từ chối dịch vụ|làm sập|tê liệt|quá tải|gián đoạn dịch vụ', re.I)
INTENT_CLAIM = re.compile(r'cố ý|có chủ đích|chủ động tấn công|âm mưu|mục đích tấn công|tấn công', re.I)
SCAN_CLAIM = re.compile(r'quét cổng|port ?scan', re.I)
DEVICE_CLAIM = re.compile(r'(?:esp32|thiết bị|board|đèn|quạt).{0,50}(?:nhận lệnh|thực thi|bật|tắt|điều khiển|nhận được lệnh)', re.I)
SENDER_CLAIM = re.compile(r'tấn công|attacker|thủ phạm|kẻ gửi|máy gửi|người gửi|nguồn gửi', re.I)
GATEWAY_CLAIM = re.compile(r'gateway\s+(?:của\s+)?(?:mạng\s+)?docker|cổng gateway', re.I)
QUANTITY = re.compile(r'(\d+)\s*(?:gói|packet|SYN|kết nối|flow|lần|cổng|port)', re.I)
GATEWAY_HEDGE = re.compile(r'có dạng|chưa đối chiếu|có thể là|nghi là|chưa kết luận', re.I)
UNSURE = re.compile(r'chưa|không|khó|có thể|giả thuyết|nếu|khả năng|có dạng|nghi', re.I)
ACL_NARRATIVE = re.compile(r'\bACL\b|PUBACK|đăng nhập.{0,40}(?:PUBLISH|publish)', re.I)
HEDGED = re.compile(r'chưa (?:thấy|ghi nhận|có bằng chứng|xác minh)|theo bằng chứng|từ yêu cầu này', re.I)
IPV4 = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
CLOCK = re.compile(r'\b\d{1,2}:\d{2}(?::\d{2})?\b|\b\d{4}-\d{2}-\d{2}T')


# Read-only SOAR adapter that is always appropriate for a rule. Listing it first is a code
# decision (labelled rule_default), so evidence collection never depends on the model's pick.
DEFAULT_READONLY = {'110101': 'review_acl', '110190': 'verify_replay_protection', '110200': 'review_light_policy',
                    '110170': 'collect_network_evidence', '110171': 'collect_network_evidence'}


def _unrecorded_account(value, facts):
    """An account/device name is only allowed if it is the recorded account or target device.
    Quoting the recorded topic verbatim is fine (it contains names such as node-red)."""
    comp = facts['components']
    allowed = {comp.get('account'), comp.get('target_device')}
    text = value.replace(comp.get('topic') or '\x00', ' ')
    return any(re.search(r'(?<![\w-])' + re.escape(a) + r'(?![\w-])', text) for a in ACTORS if a not in allowed)


def allowed_codes(facts, rule_id):
    """Advice the model may choose. Containment is not offered when the ACL already blocked the request
    and the evidence shows no reason to escalate."""
    from .agent import SCENARIO_ADVICE
    codes = set(SCENARIO_ADVICE.get(rule_id, set(ACTIONS))) & set(ACTIONS)
    basis = (facts.get('investigation') or {}).get('response_basis')
    if basis is not None and not basis['contain_identity_justified']:
        codes.discard('contain_identity')
    if rule_id in NETWORK_RULES and not (basis or {}).get('connectivity_relevant'):
        codes.discard('check_connectivity')   # Wi-Fi/power checks only when the evidence shows a device or broker problem
    return codes


def _sentences(value):
    return [s for s in re.split(r'(?<=[.!?;])\s+', value) if s.strip()]


NEG_BEFORE = re.compile(r'chưa|không|khó|chẳng|nếu|giả thuyết|có thể|khả năng|nghi', re.I)
NEG_CONCLUSION = re.compile(r'không phải (?:là )?(?:một )?(?:cuộc )?(?:tấn công )?D?DoS|không (?:bị )?gián đoạn|chưa (?:bị )?gián đoạn|dịch vụ (?:vẫn )?(?:hoạt động )?bình thường', re.I)
IRRELEVANT_DEVICE = re.compile(r'\bESP32\b|đèn|quạt|vật lý|GPIO|\blệnh\b|thiết bị IoT', re.I)


def _asserted(sentence, pattern):
    """True when `pattern` is stated with no negation or hedge in the words just before it."""
    for match in pattern.finditer(sentence):
        if not NEG_BEFORE.search(sentence[max(0, match.start() - 45):match.end()]):
            return True
    return False


def _network_overclaim(value, facts, reference):
    """Statements a passive network alert can never support. Returns an error code or None."""
    net = facts.get('network') or {}
    for sentence in _sentences(value):
        if _asserted(sentence, DOS_CLAIM):
            return 'dos_without_evidence'
        if _asserted(sentence, INTENT_CLAIM):
            return 'intent_inferred_from_traffic'
        if net.get('traffic_shape') != 'port_scan_like' and _asserted(sentence, SCAN_CLAIM):
            return 'scan_claim_without_evidence'
        if _asserted(sentence, DEVICE_CLAIM):
            return 'device_impact_from_network_alert'
        for ip in IPV4.findall(sentence):
            if net.get('src_ip') and ip == net['src_ip']:
                if _asserted(sentence, SENDER_CLAIM):
                    return 'ip_presented_as_sender'
                if (net.get('is_nat_gateway') or net.get('maybe_nat')) and not re.search(r'NAT|gateway|Docker|cổng|không phải máy', sentence, re.I):
                    return 'nat_ip_without_context'
    if NEG_CONCLUSION.search(value):
        return 'negative_claim_without_evidence'   # "not DoS" / "service not disrupted" was never measured
    if GATEWAY_CLAIM.search(value) and not net.get('topology_verified') and not GATEWAY_HEDGE.search(value):
        return 'gateway_claim_without_topology'
    for number in QUANTITY.findall(value):
        if not re.search(r'(?<!\d)' + re.escape(number) + r'(?!\d)', reference):
            return 'invented_quantity'
    # A TCP SYN alert has no device in it: talking about the ESP32, lights or commands is off topic
    # unless the evidence actually shows a device or broker problem.
    if (facts.get('incident') or {}).get('rule_id') == '110170' and not (net.get('device_timeouts') or net.get('broker_unhealthy')) \
            and IRRELEVANT_DEVICE.search(value):
        return 'irrelevant_to_network_alert'
    return None


def _ip_without_context(value, facts):
    """An IP must be described as what the broker saw directly (and a Docker gateway is not the sender)."""
    inv = facts.get('investigation')
    if not inv or not (inv.get('fields') or {}).get('source_ip'):
        return False
    for found in IPV4.findall(value):
        if not re.search(r'trực tiếp|broker (?:nhìn )?thấy|nhìn thấy tại broker', value, re.I):
            return True
        direct = inv['fields']['source_ip']['direct_at_broker']
        if direct['value'] and found == direct['value']['ip'] and direct['value']['address_kind'] == 'docker_bridge_gateway' and not re.search(r'gateway|Docker|NAT', value, re.I):
            return True
    return False


def llm_schema(facts, rule_id, active=TEXT_FIELDS):
    codes = sorted(allowed_codes(facts, rule_id))
    string = {'type': 'string'}
    props = {name: string for name in active}
    props['muc_chac_chan'] = {'type': 'string', 'enum': ['low', 'medium', 'high']}
    props['chua_xac_minh'] = {'type': 'array', 'items': string}
    props['khuyen_nghi'] = {'type': 'array', 'items': {'type': 'string', 'enum': codes}}
    props['evidence_refs'] = {'type': 'array', 'items': {'type': 'string', 'enum': facts['known_refs']}}
    return {'type': 'object', 'additionalProperties': False, 'required': sorted(props), 'properties': props}


def build_prompt(facts, active=TEXT_FIELDS, rule_id=None):
    guide_for = field_guide(rule_id)
    guide = '\n'.join('- ' + k + ' (tối đa ' + str(MAX_FIELD[k]) + ' ký tự): ' + guide_for[k] for k in active)
    body = json.dumps(llm_view(facts), ensure_ascii=False, separators=(',', ':'))
    return ('Dữ kiện sự cố (JSON):\n' + body + '\n\nCác trường cần viết:\n' + guide +
            '\n- chua_xac_minh: 0-2 khoảng trống ảnh hưởng trực tiếp tới kết luận (mỗi điều tối đa 160 ký tự); không thêm câu dè dặt cho đủ mục.'
            '\n- khuyen_nghi: 1-2 mã hành động từ danh sách cho phép.'
            '\n- muc_chac_chan: mức chắc chắn của giả thuyết nguyên nhân.'
            + ('\n- evidence_refs: BẮT BUỘC có mã cảnh báo gốc ' + facts['primary_ref'] + ' và tối đa 1 mã khác trong ref_hop_le.'
             if facts.get('primary_ref') else '\n- evidence_refs: tối đa 2 mã trong ref_hop_le đã dùng để kết luận.'))


def _facts_text(facts):
    return json.dumps(facts, ensure_ascii=False, default=str)


def validate_fields(raw, facts, rule_id, active=TEXT_FIELDS):
    """Return (clean_fields, errors). Errors are per-field codes; clean_fields holds valid ones."""
    from .agent import SCENARIO_ADVICE
    if not isinstance(raw, dict):
        raise ValueError('model_schema_violation')
    clean, errors = {}, {}
    reference = _facts_text(facts)
    ladder = {s['key']: s['state'] for s in facts['command_ladder']}
    for name in active:
        value = raw.get(name)
        if not isinstance(value, str) or not value.strip():
            errors[name] = 'missing_or_not_text'
            continue
        value = ' '.join(value.split())
        problem = None
        if len(value) > MAX_FIELD[name]:
            problem = 'too_long'
        elif any(ord(c) < 32 for c in value) or re.search(r'https?://|```|[\u3400-\u9fff\uac00-\ud7af]', value):
            problem = 'unsafe_or_non_vietnamese'
        elif BANNED.search(value):
            problem = 'unproven_accusation'
        elif any(ip not in reference for ip in IPV4.findall(value)):
            problem = 'invented_ip'
        elif _ip_without_context(value, facts):
            problem = 'ip_without_direct_or_nat_context'
        elif any(c not in reference for c in CLOCK.findall(value)):
            problem = 'invented_timestamp'
        elif _unrecorded_account(value, facts):
            problem = 'invented_account'
        elif RULE_AS_CAUSE.search(value):
            problem = 'rule_id_is_not_evidence'
        elif rule_id != '110101' and ACL_NARRATIVE.search(value):
            problem = 'acl_narrative_outside_scope'
        elif rule_id in NETWORK_RULES and _network_overclaim(value, facts, reference):
            problem = _network_overclaim(value, facts, reference)
        elif NORMALIZING.search(value):
            problem = 'declares_normal_without_evidence'
        elif EXCLUDES_CAUSE.search(value) and not HEDGED.search(value):
            problem = 'excludes_cause_without_evidence'
        elif ladder.get('physical_effect') != 'confirmed' and PHYSICAL_CLAIM.search(value):
            problem = 'physical_effect_not_verified'
        elif NO_IMPACT.search(value) and not HEDGED.search(value):
            problem = 'unverified_negative_claim'
        elif ladder.get('device_ack') != 'confirmed' and EXECUTION_CLAIM.search(value) and not NEGATION.search(value):
            problem = 'accepted_treated_as_executed'
        if problem:
            errors[name] = problem
        else:
            clean[name] = value
    refs = raw.get('evidence_refs')
    if (isinstance(refs, list) and refs and all(isinstance(r, str) for r in refs)
            and set(refs) <= set(facts['known_refs'])):
        clean['evidence_refs'] = sorted(set(refs))[:4]
    else:
        errors['evidence_refs'] = 'unknown_or_missing_reference'
    allowed = allowed_codes(facts, rule_id)
    codes = raw.get('khuyen_nghi')
    if isinstance(codes, list) and codes and all(isinstance(c, str) and c in allowed for c in codes):
        clean['khuyen_nghi'] = list(dict.fromkeys(codes))[:3]
    else:
        errors['khuyen_nghi'] = 'recommendation_not_allowed'
    unknown = raw.get('chua_xac_minh')
    if isinstance(unknown, list) and all(isinstance(u, str) and 5 <= len(u) <= 200 for u in unknown):
        extra = [' '.join(u.split()) for u in unknown[:3]]
        if any(BANNED.search(u) or any(ip not in reference for ip in IPV4.findall(u)) for u in extra):
            errors['chua_xac_minh'] = 'unproven_or_invented'
        else:
            clean['chua_xac_minh'] = extra
    else:
        errors['chua_xac_minh'] = 'missing'
    if raw.get('muc_chac_chan') in ('low', 'medium', 'high'):
        clean['muc_chac_chan'] = raw['muc_chac_chan']
    else:
        errors['muc_chac_chan'] = 'invalid_enum'
    return clean, errors


WHO_ROW = re.compile(r'(ip|nguồn|caller|tài khoản|danh tính|thiết bị đích|topic|client|máy gửi)', re.I)
IMPACT_ROW = re.compile(r'gián đoạn|mất kết nối|sức khỏe|ESP32|tác động', re.I)


def _who_text(inv):
    """Who/what is involved, only from investigation rows. Unknowns are collapsed into one short clause."""
    rows = inv['display_rows']
    known = [r for r in rows if r['status'] == 'CONFIRMED' and WHO_ROW.search(r['label'])][:3]
    unknown = [r['label'] for r in rows if r['status'] == 'UNKNOWN' and WHO_ROW.search(r['label'])][:3]
    parts = []
    for r in known:
        note = (r.get('note') or '').rstrip('.')
        parts.append('%s: %s%s.' % (r['label'], r['value'], (' (' + note + ')') if note and len(note) <= 110 else ''))
    if unknown:
        parts.append('Chưa xác định: ' + ', '.join(u[0].lower() + u[1:] for u in unknown) + '.')
    return ' '.join(parts)


def _impact_text(inv):
    rows = [r for r in inv['display_rows'] if IMPACT_ROW.search(r['label'])][:2]
    return ' '.join('%s: %s.' % (r['label'], r['value']) for r in rows)


def template_fields(facts, context):
    """Deterministic wording used when the model is absent or a field failed validation."""
    rule = facts['incident']['rule_id']
    summary, causes, codes = TEXT.get(rule, (DETECTION_MEANING.get(rule, ''), ['Chưa đủ bằng chứng để nêu nguyên nhân.'], ['request_analyst_review']))
    ladder = {s['key']: s for s in facts['command_ladder']}
    # Physical observation is a separate level; its absence must not erase a
    # recorded denial, forward, execution or software-state observation.
    outcome = next((s for s in facts['command_ladder'] if s['state'] == 'denied'), None)
    if not outcome:
        outcome = next((s for s in reversed(facts['command_ladder'])
                        if s['state'] == 'confirmed' and s['key'] != 'requested'), None)
    impact = outcome['basis'] if outcome else None
    if rule == '110190' and impact and outcome['key'] != 'dispatched':
        dispatched = ladder.get('dispatched') or {}
        if dispatched.get('state') == 'confirmed':
            impact += ' ' + dispatched['basis']
    inv = facts.get('investigation')
    narrative = 'Các mốc đã ghi nhận: ' + ' '.join(f['text'] for f in facts['recorded_facts'][:4])
    if inv:  # who / what / from where / against what / reaction / impact, written by code from CONFIRMED fields
        marks = [t for t in inv['timeline'] if t['event'] != 'Broker trả PUBACK']
        narrative = 'Diễn biến (giờ UTC theo log): ' + '; '.join('%s %s%s' % (t['time'][11:19], t['event'], (' (m%s)' % t['detail']['mid']) if 'mid' in t['detail'] else '') for t in marks)
    return {
        'phat_hien': inv['summary_vi'].split('. ')[0].rstrip('.') + '.' if inv else DETECTION_MEANING.get(rule, summary),
        'ai_thuc_hien': ((inv.get('who_vi') or _who_text(inv)) if inv else '') or ('Tài khoản ghi nhận: ' + (facts['components']['account'] or 'chưa xác định') + '.'),
        'dien_bien': narrative,
        'nguyen_nhan': ((inv.get('shape_vi') + ' ') if inv and inv.get('shape_vi') else '') + 'Giả thuyết cần kiểm chứng: ' + causes[0],
        'anh_huong_esp32': impact or ((inv.get('impact_vi') or _impact_text(inv)) if inv else '') or 'Chưa có bằng chứng về ảnh hưởng lên thiết bị.',
        'ly_do_nguy_hiem': facts['severity']['reason'],
        'giai_thich_khuyen_nghi': 'Các bước này chỉ để điều tra và kiểm chứng; mọi thay đổi hệ thống phải qua phê duyệt của người vận hành.',
        'ket_luan': ('. '.join(inv['summary_vi'].split('. ')[1:]) or inv['summary_vi'] if inv else 'Sự cố "' + facts['incident']['scenario'] + '" đã được ghi nhận. ' + facts['severity']['reason']),
        'muc_chac_chan': 'low', 'chua_xac_minh': facts['unverified'][:2],
        'khuyen_nghi': list(codes)[:3], 'evidence_refs': facts['known_refs'][:3]}


def investigation_items(facts):
    """Section 2 rows with a status tag and the evidence each row rests on (any scenario)."""
    inv = facts.get('investigation')
    if not inv:
        return None
    items = []
    for r in inv.get('display_rows', []):
        items.append({'label': r['label'], 'value': r['value'], 'status': r['status'], 'sources': r['sources'], 'note': r.get('note')})
    items.append({'label': 'Có được phép hay không', 'value': 'Chưa xác định — cần đối chiếu với phiên kiểm thử được cấp phép', 'status': 'UNKNOWN', 'sources': [], 'note': None})
    return items


def assemble(facts, context, fields, errors, from_model, active=TEXT_FIELDS):
    """Merge model fields with templates and build the 10 labelled sections."""
    template = template_fields(facts, context)
    origin = {}
    merged = {}
    for name in list(template):
        if from_model and name in fields:
            merged[name], origin[name] = fields[name], 'ai_inference'
        elif name in TEXT_FIELDS and name not in active:
            merged[name], origin[name] = template[name], 'deterministic'
        else:
            merged[name], origin[name] = template[name], 'rule_template'
    rule = facts['incident']['rule_id']
    default = DEFAULT_READONLY.get(rule)
    ai_codes = list(merged['khuyen_nghi']) if origin['khuyen_nghi'] == 'ai_inference' else []
    codes = ([default] if default else []) + [c for c in merged['khuyen_nghi'] if c != default]
    merged['khuyen_nghi'] = codes[:3]
    code_items = [{'code': c, 'text': ACTIONS[c], 'origin': 'rule_default' if c == default and c not in ai_codes
                   else 'ai_inference' if c in ai_codes else 'rule_template'} for c in merged['khuyen_nghi']]
    ladder = facts['command_ladder']
    unverified = list(dict.fromkeys(facts['unverified'] + (fields.get('chua_xac_minh') or [] if from_model else [])))
    sev = facts['severity']
    sections = [
        {'n': 1, 'key': 'phat_hien', 'title': 'Phát hiện điều gì?', 'origin': origin['phat_hien'], 'content': merged['phat_hien']},
        {'n': 2, 'key': 'lien_quan', 'title': 'Ai hoặc thành phần nào liên quan?', 'origin': 'deterministic',
         'content': merged['ai_thuc_hien'], 'content_origin': origin['ai_thuc_hien'], 'items': investigation_items(facts) or [
            {'label': 'Thiết bị đích', 'value': facts['components']['target_device'] or 'Chưa xác định'},
            {'label': 'Tài khoản MQTT ghi nhận', 'value': facts['components']['account'] or 'Không có trong bằng chứng'},
            {'label': 'Topic', 'value': facts['components']['topic'] or 'Không có trong bằng chứng'},
            {'label': 'Mã liên kết lệnh', 'value': facts['components']['correlation_id'] or 'Không có'},
            {'label': 'Có được phép hay không', 'value': 'Chưa xác định — cần đối chiếu với phiên kiểm thử được cấp phép'}]},
        {'n': 3, 'key': 'dien_bien', 'title': 'Sự cố xảy ra như thế nào?', 'origin': origin['dien_bien'], 'content': merged['dien_bien'],
         'timeline': [{'ref': f['ref'], 'text': f['text']} for f in facts['recorded_facts']]},
        {'n': 4, 'key': 'nguyen_nhan', 'title': 'Nguyên nhân có khả năng cao nhất là gì?', 'origin': origin['nguyen_nhan'],
         'content': merged['nguyen_nhan'], 'certainty': merged['muc_chac_chan'],
         'note': 'Đây là giả thuyết của phân tích, không phải kết luận đã chứng minh.'},
        {'n': 5, 'key': 'anh_huong_esp32', 'title': ('Hậu quả đã xác nhận và chưa xác nhận' if rule in NETWORK_RULES else 'Thiết bị ESP32 bị ảnh hưởng ra sao?'),
         'origin': origin['anh_huong_esp32'],
         'content': merged['anh_huong_esp32'], 'ladder': ladder},
        {'n': 6, 'key': 'bang_chung', 'title': 'Bằng chứng đã xác nhận', 'origin': 'deterministic', 'items': facts['recorded_facts']},
        {'n': 7, 'key': 'chua_xac_minh', 'title': 'Điều gì chưa thể xác minh?', 'origin': 'deterministic', 'items': unverified},
        {'n': 8, 'key': 'muc_nguy_hiem', 'title': 'Mức độ nguy hiểm và lý do', 'origin': 'deterministic',
         'level': sev['level'], 'content': sev['reason'], 'ai_explanation': merged['ly_do_nguy_hiem'],
         'ai_explanation_origin': origin['ly_do_nguy_hiem']},
        {'n': 9, 'key': 'khuyen_nghi', 'title': 'Khuyến nghị xử lý', 'origin': 'mixed' if ai_codes else origin['khuyen_nghi'],
         'items': code_items, 'content': merged['giai_thich_khuyen_nghi'],
         'note': 'AI chỉ đề xuất. Chỉ SOAR thực thi, và chỉ sau khi người vận hành phê duyệt.'},
        {'n': 10, 'key': 'ket_luan', 'title': 'Kết luận dễ hiểu', 'origin': origin['ket_luan'], 'content': merged['ket_luan']}]
    return merged, origin, sections


def legacy_assessment(merged):
    """Shape expected by the existing validator, evidence gate and dashboard."""
    return {'summary': merged['ket_luan'], 'suspected_causes': [merged['nguyen_nhan']],
            'evidence_refs': merged['evidence_refs'][:6],
            'uncertainty': (merged['chua_xac_minh'] or ['Kết luận giới hạn trong bằng chứng và cửa sổ truy vấn của sự cố này.'])[:3],
            'recommendation_codes': merged['khuyen_nghi'], 'confidence': merged['muc_chac_chan']}


def markdown(report):
    lines = ['# PHÂN TÍCH SỰ CỐ IoT', '',
             '**Sự cố:** ' + report['facts']['incident']['scenario'] + ' · rule ' + report['facts']['incident']['rule_id'] +
             ' · ' + (report['facts']['incident']['alert_time_vn'] or '') + ' (giờ VN)',
             '**Nguồn phân tích:** ' + report['backend'] + (' · ' + str(report.get('model')) if report.get('model') else '') +
             (' · lý do fallback: ' + str(report['fallback_reason']) if report.get('fallback_reason') else ''),
             '**Chỉ tư vấn** — không có quyền phê duyệt hay thực thi.', '']
    tags = {'mixed': '[quy tắc + AI]', 'deterministic': '[dữ kiện hệ thống]', 'ai_inference': '[AI suy luận]', 'rule_template': '[văn bản mẫu theo rule]'}
    for s in report['sections']:
        lines += ['## ' + str(s['n']) + '. ' + s['title'] + ' ' + tags.get(s['origin'], ''), '']
        if s.get('content'):
            lines += [s['content'], '']
        for item in s.get('items') or []:
            if isinstance(item, dict):
                lines.append('- ' + (item.get('label') or item.get('code') or item.get('ref') or '') + ': ' + str(item.get('value') or item.get('text')))
            else:
                lines.append('- ' + str(item))
        for step in s.get('ladder') or []:
            lines.append('- ' + step['title'] + ' — **' + step['state_label'] + '**. ' + step['basis'])
        lines.append('')
    return '\n'.join(lines) + '\n'
