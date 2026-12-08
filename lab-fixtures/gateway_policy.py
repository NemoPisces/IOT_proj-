"""Lab gateway authorization policy — PURE logic, no MQTT/GPIO, offline-testable.

The gateway runs with a privileged service identity and relays requests from lower-trust
callers to the ESP32. In 'safe' mode it enforces a per-caller action allowlist
(physical01-tester may request set_fan only). In 'fixture' mode it DELIBERATELY omits that
check — a confused-deputy flaw installed on purpose for the lab, not a production vulnerability.

Identity of the caller is bound by the broker ACL topic the request arrived on, never by a
payload-declared actor. Evidence events preserve actor_origin, the service forwarder identity
and a correlation_id so the collector can join the original request to the device execution.
"""

DEVICE = 'esp32-s3-01'
PREFIX = 'lab/physical01/' + DEVICE
FORWARD_TOPIC = PREFIX + '/forward'              # ESP32 lab Gate reads this (ARM/TTL enforced there)
EVIDENCE_TOPIC = 'lab/devices/' + DEVICE + '/events'  # collector-normalised device namespace
SERVICE_IDENTITY = 'physical01-gateway'
SCENARIO = 'SC-PHYSICAL-01'
SCENARIO_REPLAY = 'SC-REPLAY-01'
ID_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
REPLAY_GUARD_MODES = ('on', 'off')

# What the gateway is SUPPOSED to allow each caller to request.
ALLOWED_ACTIONS = {'physical01-tester': ('set_fan',)}
SUPPORTED = ('set_fan', 'set_light', 'set_light_mode')
# set_fan (caller's legitimate domain), set_light and set_light_mode are all relayed to the
# ARM-gated lab path. set_fan is always within the caller's rights; set_light or
# set_light_mode forwarded while NOT authorized (fixture mode) is the privilege escalation.
# set_light_mode flips the lamp's automation back to 'auto' so physical motion (PIR) drives
# GPIO5 again - a physical effect the caller could never cause directly.
LAB_PATH_ACTIONS = ('set_fan', 'set_light', 'set_light_mode')
LIGHT_MODES = ('auto', 'manual')


def decide(actor_origin, action, mode):
    """Return (allowed: bool, reason: str). mode is 'safe' or 'fixture'."""
    if mode not in ('safe', 'fixture'):
        raise ValueError('invalid_mode')
    if action not in SUPPORTED:
        return False, 'unsupported_action'
    allowed_here = action in ALLOWED_ACTIONS.get(actor_origin, ())
    if mode == 'safe':
        return (True, 'authorized') if allowed_here else (False, 'not_authorized_for_action')
    # fixture: the per-caller action check is skipped on purpose (confused deputy).
    return True, ('authorized' if allowed_here else 'authz_check_skipped_confused_deputy')


def evidence_event_type(action, allowed, reason):
    """Map a decision to (event_type, result). Only a genuinely over-privileged forward
    becomes an escalation event; a denied request is a low-severity access-denied record."""
    if not allowed:
        return 'gateway_request_denied', 'rejected'
    if action in LAB_PATH_ACTIONS and reason == 'authz_check_skipped_confused_deputy':
        return 'gateway_privilege_escalation_forwarded', 'success'
    return 'gateway_request_forwarded', 'success'


def _valid_id(value):
    return isinstance(value, str) and 1 <= len(value) <= 80 and all(c in ID_CHARS for c in value)


def build_forward_request(correlation_id, session_id, device_boot_id, on, now,
                          action='set_light', fan=None, mode=None, ttl_seconds=15):
    """Build the FORWARD-topic payload the ESP32 lab Gate validates. Session/boot come from
    the device's own observed state/status, not from the caller."""
    if not _valid_id(correlation_id):
        raise ValueError('invalid_correlation_id')
    if not (isinstance(session_id, str) and 16 <= len(session_id) <= 64):
        raise ValueError('invalid_session')
    if not (isinstance(device_boot_id, str) and device_boot_id):
        raise ValueError('invalid_boot')
    if type(now) is not int or action not in ('set_fan', 'set_light', 'set_light_mode'):
        raise ValueError('invalid_forward_request')
    req = {'scenario_id': SCENARIO, 'session_id': session_id, 'boot_id': device_boot_id,
           'request_id': correlation_id, 'issued_at_epoch': now, 'ttl_seconds': ttl_seconds,
           'action': action}
    if action == 'set_light_mode':
        if mode not in LIGHT_MODES:
            raise ValueError('invalid_mode')
        req['mode'] = mode
        return req
    if type(on) is not bool:
        raise ValueError('invalid_forward_request')
    req['on'] = on
    if action == 'set_fan':
        if fan not in (1, 2):
            raise ValueError('invalid_fan')
        req['fan'] = fan
    return req


def build_evidence_event(seq, actor_origin, action, mode, allowed, reason, correlation_id,
                         device_timestamp, run_id=None, requested_on=None, requested_mode=None,
                         test_fixture=False):
    """Full device-namespace envelope the collector will normalise (source preserved as
    device_source='gateway_lab'; the broker still binds the writing principal)."""
    event_type, result = evidence_event_type(action, allowed, reason)
    payload = {'actor_origin': actor_origin, 'identity_basis': 'broker_acl_protected_topic',
               'forwarded_service_identity': SERVICE_IDENTITY, 'requested_action': action,
               'gateway_mode': mode, 'gateway_decision': 'allow' if allowed else 'deny',
               'decision_reason': reason, 'scenario_id': SCENARIO,
               'physical_verification': 'PENDING_OPERATOR_OBSERVATION'}
    if requested_on is not None:
        payload['requested_on'] = bool(requested_on)
    if requested_mode is not None:
        payload['requested_mode'] = requested_mode
    if test_fixture:
        payload['test_fixture'] = True
    event = {'schema_version': 1, 'event_id': SERVICE_IDENTITY + '-' + str(seq),
             'device_id': DEVICE, 'source': 'gateway_lab', 'simulated': False,
             'device_timestamp': device_timestamp, 'event_type': event_type, 'result': result,
             'correlation_id': correlation_id, 'run_id': run_id or correlation_id,
             'payload': payload}
    return event


# --- SC-REPLAY-01: replay of a captured caller request ---------------------------------------
# The confused-deputy fixture is orthogonal to this: here the caller's action (set_fan) is fully
# within its rights. The flaw is that a VULNERABLE gateway re-mints a fresh request_id + fresh
# timestamp on every forward, so the ESP32 cannot tell a replayed request from a new one and
# re-executes it. The hardened gateway PRESERVES the caller's nonce, letting the device's own
# dedup (seen request_id) reject the replay. The device is never weakened - only the gateway.

def forward_request_id(caller_request_id, replay_guard, mint_seq):
    """request_id the gateway stamps on the forward it sends the device.
    replay_guard 'on'  -> preserve the caller nonce (device can dedup a replay);
    replay_guard 'off' -> re-mint a unique id per forward (defeats device dedup = vulnerable)."""
    if replay_guard not in REPLAY_GUARD_MODES:
        raise ValueError('invalid_replay_guard')
    if not _valid_id(caller_request_id):
        raise ValueError('invalid_correlation_id')
    if replay_guard == 'on':
        return caller_request_id
    if type(mint_seq) is not int or mint_seq < 0:
        raise ValueError('invalid_mint_seq')
    return (caller_request_id[:72] + '-r' + str(mint_seq))[:80]


def build_replay_event(seq, actor_origin, caller_request_id, replay_guard, forwarded_as_fresh,
                       device_timestamp, run_id=None):
    """Device-namespace evidence that the gateway saw a caller request_id it had already relayed
    - i.e. a replay attempt. In vulnerable mode it re-minted a fresh nonce and the device
    re-executed (forwarded_as_fresh True = attack succeeded); with the guard on it preserved the
    nonce so the device rejects the duplicate (forwarded_as_fresh False)."""
    if replay_guard not in REPLAY_GUARD_MODES:
        raise ValueError('invalid_replay_guard')
    payload = {'actor_origin': actor_origin, 'identity_basis': 'broker_acl_protected_topic',
               'forwarded_service_identity': SERVICE_IDENTITY,
               'original_request_id': caller_request_id,
               'gateway_replay_guard': replay_guard,
               'forwarded_as_fresh_nonce': bool(forwarded_as_fresh),
               'scenario_id': SCENARIO_REPLAY,
               'physical_verification': 'PENDING_OPERATOR_OBSERVATION'}
    return {'schema_version': 1, 'event_id': SERVICE_IDENTITY + '-' + str(seq),
            'device_id': DEVICE, 'source': 'gateway_lab', 'simulated': False,
            'device_timestamp': device_timestamp,
            'event_type': 'replay_attempt_detected',
            'result': 'success' if forwarded_as_fresh else 'rejected',
            'correlation_id': caller_request_id, 'run_id': run_id or caller_request_id,
            'payload': payload}
