"""Session-scoped lab requests. Broker ACL topic, not payload actor, binds identity."""
import json

DEVICE = 'esp32-s3-01'
PREFIX = 'lab/physical01/' + DEVICE
REQUEST = PREFIX + '/request'
RESTORE = PREFIX + '/restore'
# FORWARD carries requests relayed by the lab gateway service identity. The gateway,
# not this device, is the confused deputy; the device still enforces ARM/session/TTL.
FORWARD = PREFIX + '/forward'
ROLES = {REQUEST: 'physical01-tester', RESTORE: 'physical01-responder',
         FORWARD: 'physical01-gateway'}
ID_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'


class Gate:
    def __init__(self, mapping, session_id, clock, diff, arm_seconds=180):
        if not isinstance(session_id, str) or not 16 <= len(session_id) <= 64:
            raise ValueError('invalid_session')
        if type(arm_seconds) is not int or not 30 <= arm_seconds <= 180:
            raise ValueError('invalid_arm_window')
        self.mapping, self.session_id = mapping, session_id
        self.clock, self.diff, self.arm_seconds = clock, diff, arm_seconds
        self.armed = False
        self.started = None
        self.connected_once = False
        self.used = False
        self.suppress_used = False
        self.light_on_used = False
        self.light_off_used = False
        self.fan_actions = 0
        self.light_mode_changes = 0
        self.seen = []

    def arm_local(self):
        if self.started is not None: raise ValueError('session_already_used')
        self.armed = True
        self.started = self.clock()

    def watch(self, connected):
        if not self.armed: return None
        elapsed = self.diff(self.clock(), self.started)
        reason = None
        if elapsed >= self.arm_seconds * 1000: reason = 'local_arm_expired'
        elif not connected and self.connected_once: reason = 'mqtt_disconnected'
        elif not connected and elapsed >= 30000: reason = 'mqtt_not_ready'
        elif self.mapping.state == 'RESTORED': reason = self.mapping.restore_reason or 'mapping_restored'
        if reason:
            self.armed = False
            return reason
        if connected: self.connected_once = True
        return None

    def apply(self, raw, topic, retained, now_epoch, boot_id, connected):
        if topic not in ROLES: raise ValueError('topic_not_allowed')
        if retained or not isinstance(raw, (str, bytes)) or len(raw) > 1024:
            raise ValueError('retained_or_oversized')
        try: obj = json.loads(raw)
        except (ValueError, UnicodeError): raise ValueError('invalid_json')
        if not isinstance(obj, dict): raise ValueError('object_required')
        keys = {'scenario_id', 'session_id', 'boot_id', 'request_id', 'issued_at_epoch',
                'ttl_seconds', 'action', 'lease_seconds', 'on', 'fan', 'mode'}
        if any(key not in keys for key in obj): raise ValueError('unknown_fields')
        rid = obj.get('request_id')
        if not isinstance(rid, str) or not 1 <= len(rid) <= 80 or not all(c in ID_CHARS for c in rid):
            raise ValueError('invalid_request_id')
        if obj.get('scenario_id') != 'SC-PHYSICAL-01' or obj.get('session_id') != self.session_id:
            raise ValueError('wrong_scenario_or_session')
        if not isinstance(boot_id, str) or not boot_id or obj.get('boot_id') != boot_id:
            raise ValueError('wrong_boot')
        issued, ttl = obj.get('issued_at_epoch'), obj.get('ttl_seconds')
        if (type(now_epoch) is not int or type(issued) is not int or type(ttl) is not int
            or not 1 <= ttl <= 30 or not -5 <= now_epoch - issued <= ttl):
            raise ValueError('clock_or_expiry')
        if not connected: raise ValueError('mqtt_not_ready')
        if rid in self.seen: raise ValueError('duplicate_request')
        actor = ROLES[topic]
        action = obj.get('action')
        light_value = None
        fan_value = None
        mode_value = None
        if action == 'invert_near_far' and topic == REQUEST:
            elapsed = self.diff(self.clock(), self.started) if self.started is not None else 999999
            if not self.armed or not 0 <= elapsed < self.arm_seconds * 1000:
                raise ValueError('local_arm_required')
            if self.used or self.mapping.state != 'BASELINE': raise ValueError('inversion_already_used')
            lease = obj.get('lease_seconds')
            remaining = (self.arm_seconds * 1000 - elapsed) // 1000
            if type(lease) is not int or not 10 <= lease <= 60 or lease > remaining:
                raise ValueError('invalid_lease')
            self.mapping.duration = lease
            self.mapping.arm_local()
            self.mapping.tick(True)
            self.used = True
        elif action == 'suppress_light' and topic == REQUEST:
            if 'lease_seconds' in obj: raise ValueError('suppress_has_no_lease')
            elapsed = self.diff(self.clock(), self.started) if self.started is not None else 999999
            if not self.armed or not 0 <= elapsed < self.arm_seconds * 1000:
                raise ValueError('local_arm_required')
            if self.suppress_used: raise ValueError('suppress_already_used')
            self.mapping.suppress_light = True
            self.suppress_used = True
        elif action == 'set_light' and topic == FORWARD:
            # Relayed by the gateway service identity; the device still demands a live,
            # locally-armed session and a hard one-ON / one-OFF budget on GPIO5.
            if 'lease_seconds' in obj: raise ValueError('set_light_has_no_lease')
            on = obj.get('on')
            if type(on) is not bool: raise ValueError('invalid_light_state')
            elapsed = self.diff(self.clock(), self.started) if self.started is not None else 999999
            if not self.armed or not 0 <= elapsed < self.arm_seconds * 1000:
                raise ValueError('local_arm_required')
            if on and self.light_on_used: raise ValueError('light_on_budget_used')
            if not on and self.light_off_used: raise ValueError('light_off_budget_used')
            if on: self.light_on_used = True
            else: self.light_off_used = True
            light_value = on
        elif action == 'set_fan' and topic == FORWARD:
            # Fan is the caller's legitimate domain; still ARM/session/TTL-gated and bounded.
            if 'lease_seconds' in obj: raise ValueError('set_fan_has_no_lease')
            fan = obj.get('fan')
            on = obj.get('on')
            if fan not in (1, 2) or type(on) is not bool: raise ValueError('invalid_fan_request')
            elapsed = self.diff(self.clock(), self.started) if self.started is not None else 999999
            if not self.armed or not 0 <= elapsed < self.arm_seconds * 1000:
                raise ValueError('local_arm_required')
            if self.fan_actions >= 8: raise ValueError('fan_budget_exhausted')
            self.fan_actions += 1
            fan_value = (fan, on)
        elif action == 'set_light_mode' and topic == FORWARD:
            # Relayed by the gateway service identity: flips the lamp automation mode so
            # physical motion (PIR) drives GPIO5 again - a physical effect the caller could
            # never cause directly. Still ARM/session/TTL-gated and bounded.
            if 'lease_seconds' in obj: raise ValueError('set_light_mode_has_no_lease')
            mode = obj.get('mode')
            if mode not in ('auto', 'manual'): raise ValueError('invalid_light_mode')
            elapsed = self.diff(self.clock(), self.started) if self.started is not None else 999999
            if not self.armed or not 0 <= elapsed < self.arm_seconds * 1000:
                raise ValueError('local_arm_required')
            if self.light_mode_changes >= 4: raise ValueError('light_mode_budget_exhausted')
            self.light_mode_changes += 1
            mode_value = mode
        elif action == 'restore_baseline' and topic == RESTORE:
            if 'lease_seconds' in obj: raise ValueError('restore_has_no_lease')
            self.mapping.suppress_light = False
            self.mapping.restore('approved_responder_request')
            self.armed = False
        else:
            raise ValueError('role_action_mismatch')
        self.seen.append(rid)
        self.seen = self.seen[-16:]
        result = {'scenario_id': 'SC-PHYSICAL-01', 'session_id': self.session_id, 'run_id': self.session_id,
            'request_id': rid, 'actor_id': actor, 'identity_basis': 'broker_acl_protected_topic',
            'action': action, 'lab_simulation': True, 'physical_verification': 'PENDING_OPERATOR_OBSERVATION'}
        if action == 'set_light':
            result['requested_on'] = light_value
        elif action == 'set_fan':
            result['fan'] = fan_value[0]
            result['requested_on'] = fan_value[1]
        elif action == 'set_light_mode':
            result['requested_mode'] = mode_value
        return result

    def status(self):
        return {'scenario_id': 'SC-PHYSICAL-01', 'session_id': self.session_id,
            'lab_armed': self.armed, 'mapping_state': self.mapping.state,
            'inversion_used': self.used, 'light_suppressed': self.mapping.suppress_light,
            'light_on_used': self.light_on_used, 'light_off_used': self.light_off_used,
            'light_mode_changes': self.light_mode_changes,
            'mapping_version': 'near-far-inverted-v1'
            if self.mapping.state == 'INVERTED' else 'near-far-baseline-v1'}
