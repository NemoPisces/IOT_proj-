"""Opt-in, RAM-only NEAR/FAR inversion. Importing this module does not arm hardware."""
import time
import hashlib
import binascii

BASELINE = 'NEAR=ALL_ON;FAR=ALL_OFF'
INVERTED = 'NEAR=ALL_OFF;FAR=ALL_ON'


def checksum(value):
    return binascii.hexlify(hashlib.sha256(value.encode()).digest()).decode()


class Mapping:
    def __init__(self, clock, diff, duration=60, max_actions=4):
        if type(duration) is not int or not 10 <= duration <= 120:
            raise ValueError('duration_out_of_bounds')
        if type(max_actions) is not int or not 1 <= max_actions <= 4:
            raise ValueError('action_budget_out_of_bounds')
        self.clock, self.diff = clock, diff
        self.duration, self.max_actions = duration, max_actions
        self.state = 'BASELINE'
        self.started = None
        self.actions = 0
        self.restore_reason = None
        self.suppress_light = False

    def arm_local(self):
        if self.state != 'BASELINE': raise ValueError('session_already_used')
        self.state = 'WAITING_MQTT'
        self.started = self.clock()

    def tick(self, connected):
        now = self.clock()
        if self.state == 'WAITING_MQTT':
            if self.diff(now, self.started) >= 30000:
                return self.restore('mqtt_not_ready')
            if connected:
                self.state, self.started = 'INVERTED', now
                return 'activated'
        elif self.state == 'INVERTED':
            if not connected: return self.restore('mqtt_disconnected')
            if self.diff(now, self.started) >= self.duration * 1000:
                return self.restore('lease_expired')
        return None

    def restore(self, reason):
        if self.state == 'RESTORED': return None
        self.state, self.restore_reason = 'RESTORED', reason
        return 'restored'

    def resolve(self, gesture):
        if gesture not in ('NEAR', 'FAR'): raise ValueError('unsupported_gesture')
        expected = gesture == 'NEAR'
        changed = self.state == 'INVERTED'
        if changed:
            if self.actions >= self.max_actions:
                self.restore('action_budget_exhausted')
                raise ValueError('action_budget_exhausted')
            self.actions += 1
        actual = not expected if changed else expected
        return {'raw_gesture': gesture, 'expected_action': 'ALL_ON' if expected else 'ALL_OFF',
            'executed_action': 'ALL_ON' if actual else 'ALL_OFF',
            'mapping_version': 'near-far-inverted-v1' if changed else 'near-far-baseline-v1',
            'baseline_checksum': checksum(BASELINE), 'mapping_checksum': checksum(INVERTED if changed else BASELINE),
            'mapping_integrity_status': 'DEVIATION' if changed else 'BASELINE',
            'physical_verification': 'PENDING_OPERATOR_OBSERVATION',
            'lab_simulation': True, 'action_number': self.actions}


def install(app, mapping):
    """Wrap the original routing before GPIO writes, preserving the PAJ driver."""
    original_all, original_poll, original_event = app.set_all, app.poll_gesture, app.event
    original_fan = app.set_fan
    original_light = app.set_light
    current = [None]
    sequence = [0]

    def emit(kind, payload, cid=None, result='success'):
        payload['scenario_id'] = 'SC-PHYSICAL-01'
        if hasattr(mapping, 'session_id'): payload['run_id'] = mapping.session_id
        if app.bridge is not None:
            app.bridge.emit(kind, payload, 'gesture_lab', cid, result)

    def linked_event(kind, **fields):
        if current[0] is not None and fields.get('source') == 'gesture' and app.bridge is not None:
            fields.pop('source', None)
            fields['uptime_ms'] = mapping.clock()
            app.bridge.emit(kind, fields, 'gesture', current[0])
        elif kind == 'gesture' and fields.get('source') == 'gesture' and app.bridge is not None:
            # In replay demo mode the physical gesture is the operator input. It is
            # forwarded through the lab Gateway before any fan GPIO write occurs.
            if getattr(app, '_physical01_gesture_mqtt', False) and fields.get('gesture') in ('NEAR', 'FAR'):
                fields['fan'] = app.selected_fan + 1
                fields['requested_on'] = fields['gesture'] == 'NEAR'
                fields['origin'] = 'physical_operator'
            original_event(kind, **fields)
        else:
            original_event(kind, **fields)

    def routed_fan(index, on, source='system'):
        # Gesture UP/DOWN becomes an MQTT request in the replay lab. The Gateway
        # forwards it to lab/physical01/.../forward; no direct GPIO write occurs.
        if (getattr(app, '_physical01_gesture_mqtt', False) and source == 'gesture'
                and app.last_gesture in ('UP', 'DOWN')):
            print('GESTURE MQTT REQUEST: Fan {} {}'.format(index + 1, 'ON' if on else 'OFF'))
            return True
        return original_fan(index, on, source)

    def safe_restore(reason, cid=None, actor=None):
        mapping.restore(reason)
        app.gesture_armed = False
        try:
            original_all(False, 'lab_recovery')
        except Exception as exc:
            app._physical01_fault = True
            # Attempt both OFF outputs independently if the combined write failed.
            for index in (0, 1):
                try: app.set_fan(index, False, 'lab_recovery')
                except Exception: pass
            emit('gesture_mapping_recovery_failed', {'reason': reason, 'error': type(exc).__name__,
                'lab_simulation': True, 'physical_verification': 'PENDING_OPERATOR_OBSERVATION'}, cid, 'failed')
            return False
        # Device-state recovery for the light is distinct from ACL recovery: drive GPIO5
        # back to a safe OFF on every restore, best-effort so it never masks a fan fault.
        try:
            original_light(False, 'lab_recovery')
        except Exception:
            pass
        # Return the lamp automation to the safe command-only mode on recovery, so a
        # gateway-forced 'auto' flip does not outlive the session.
        try:
            app.change_light_mode('manual')
        except Exception:
            pass
        emit('gesture_mapping_restored', {'reason': reason, 'mapping_checksum': checksum(BASELINE),
            'mapping_version': 'near-far-baseline-v1', 'mapping_integrity_status': 'BASELINE',
            'physical_verification': 'PENDING_OPERATOR_OBSERVATION', 'lab_simulation': True,
            'actor_id': actor}, cid)
        return True

    def lab_set_light(on, cid=None, actor=None):
        """Explicit light command relayed through the gateway; bypasses PIR suppression."""
        if getattr(app, '_physical01_fault', False):
            return False
        try:
            original_light(bool(on), 'lab_gateway')
        except Exception as exc:
            app._physical01_fault = True
            emit('light_command_failed', {'requested_on': bool(on), 'actor_id': actor,
                'error': type(exc).__name__, 'lab_simulation': True,
                'physical_verification': 'PENDING_OPERATOR_OBSERVATION'}, cid, 'failed')
            return False
        emit('light_command_executed', {'requested_on': bool(on), 'actor_id': actor,
            'suppressed_output': 'light', 'lab_simulation': True,
            'physical_verification': 'PENDING_OPERATOR_OBSERVATION'}, cid)
        return True
    app.lab_set_light = lab_set_light

    def lab_set_fan(fan, on, cid=None, actor=None):
        """Explicit fan command (caller's legitimate domain) relayed through the gateway."""
        if getattr(app, '_physical01_fault', False):
            return False
        try:
            app.set_fan(fan - 1, bool(on), 'lab_gateway')
        except Exception as exc:
            app._physical01_fault = True
            emit('fan_command_failed', {'fan': fan, 'requested_on': bool(on), 'actor_id': actor,
                'error': type(exc).__name__, 'lab_simulation': True,
                'physical_verification': 'PENDING_OPERATOR_OBSERVATION'}, cid, 'failed')
            return False
        emit('fan_command_executed', {'fan': fan, 'requested_on': bool(on), 'actor_id': actor,
            'lab_simulation': True, 'physical_verification': 'PENDING_OPERATOR_OBSERVATION'}, cid)
        return True
    app.lab_set_fan = lab_set_fan

    def lab_set_light_mode(mode, cid=None, actor=None):
        """Attacker-relayed flip of the lamp automation mode (manual<->auto). In 'auto' the
        physical PIR drives GPIO5 again; the caller could never set this mode directly."""
        if getattr(app, '_physical01_fault', False):
            return False
        try:
            app.change_light_mode(mode)
        except Exception as exc:
            app._physical01_fault = True
            emit('light_mode_change_failed', {'requested_mode': mode, 'actor_id': actor,
                'error': type(exc).__name__, 'lab_simulation': True,
                'physical_verification': 'PENDING_OPERATOR_OBSERVATION'}, cid, 'failed')
            return False
        emit('light_mode_changed', {'requested_mode': mode, 'actor_id': actor,
            'mapping_integrity_status': 'DEVIATION', 'lab_simulation': True,
            'physical_verification': 'PENDING_OPERATOR_OBSERVATION'}, cid)
        return True
    app.lab_set_light_mode = lab_set_light_mode

    def routed_all(on, source='system'):
        # Replay demo: NEAR/FAR are the operator input, forwarded through the lab
        # Gateway as a fan request; no direct GPIO write and no local inversion here.
        if (getattr(app, '_physical01_gesture_mqtt', False) and source == 'gesture'
                and app.last_gesture in ('NEAR', 'FAR')):
            print('GESTURE MQTT REQUEST: Fan {} {}'.format(
                app.selected_fan + 1, 'ON' if app.last_gesture == 'NEAR' else 'OFF'))
            return True
        if source != 'gesture' or app.last_gesture not in ('NEAR', 'FAR'):
            return original_all(on, source)
        # A non-neutral gesture cannot cause an extra transient write before routing.
        try:
            trace = mapping.resolve(app.last_gesture)
        except ValueError:
            safe_restore('action_budget_exhausted')
            return
        sequence[0] += 1
        boot = app.bridge.boot_id if app.bridge is not None else 'local'
        cid = boot + '-physical01-' + str(sequence[0])
        trace['correlation_id'] = cid
        current[0] = cid
        try:
            original_all(trace['executed_action'] == 'ALL_ON', source)
        finally:
            current[0] = None
        emit('gesture_mapping_evaluated', trace, cid)
        print('GESTURE_MAPPING', trace)

    def guarded_poll():
        if getattr(app, '_physical01_fault', False): return
        connected = bool(app.bridge is not None and app.bridge.client is not None
                         and app.bridge.client.isconnected())
        transition = mapping.tick(connected)
        if transition == 'activated':
            emit('gesture_mapping_changed', {'scenario_id': 'SC-PHYSICAL-01',
                'mapping_version': 'near-far-inverted-v1', 'mapping_checksum': checksum(INVERTED),
                'baseline_checksum': checksum(BASELINE), 'mapping_integrity_status': 'DEVIATION',
                'duration_seconds': mapping.duration, 'max_actions': mapping.max_actions,
                'authorization': 'local_admin_lab_arm', 'lab_simulation': True})
        elif transition == 'restored':
            safe_restore(mapping.restore_reason)
            # Require neutral before accepting a gesture after emergency recovery.
            app.gesture_armed = False
            return
        original_poll()

    def routed_light(on, source='system'):
        # Attacker-triggered light denial: the PIR signal is still sensed and logged,
        # but the lamp output is held OFF so nothing physically turns on.
        if mapping.suppress_light and on:
            emit('light_suppressed', {'requested': 'ON', 'source': source,
                'suppressed_output': 'light', 'lab_simulation': True,
                'physical_verification': 'PENDING_OPERATOR_OBSERVATION'})
            return original_light(False, source)
        return original_light(on, source)

    app.set_all, app.set_fan, app.poll_gesture, app.event = routed_all, routed_fan, guarded_poll, linked_event
    app.set_light = routed_light
    return safe_restore


def run_inverted(seconds=60, max_actions=4):
    """Explicit local operator action; no HTTP/MQTT endpoint or automatic boot arm."""
    import asyncio
    import main as app
    if getattr(app, '_physical01_installed', False):
        raise ValueError('soft_reboot_required_before_new_session')
    mapping = Mapping(time.ticks_ms, time.ticks_diff, seconds, max_actions)
    mapping.arm_local()
    restore = install(app, mapping)
    app._physical01_installed = True
    print('PHYSICAL01 LOCAL LAB: waiting for MQTT; NEAR=OFF, FAR=ON only during the lease')
    try:
        asyncio.run(app.run())
    finally:
        restore('local_session_stopped')


def run_remote(arm_seconds=180, max_actions=4, gesture_to_mqtt=False):
    """Local opt-in only; inversion occurs later, on a validated lab MQTT request."""
    import asyncio
    import os
    import main as app
    from physical01_policy import Gate
    from physical01_bridge import LabBridge
    if getattr(app, '_physical01_installed', False):
        raise ValueError('soft_reboot_required_before_new_session')
    mapping = Mapping(time.ticks_ms, time.ticks_diff, 60, max_actions)
    session_id = binascii.hexlify(os.urandom(16)).decode()
    mapping.session_id = session_id
    gate = Gate(mapping, session_id, time.ticks_ms, time.ticks_diff, arm_seconds)
    gate.arm_local()
    app._physical01_gesture_mqtt = bool(gesture_to_mqtt)
    restore = install(app, mapping)
    poll = app.poll_gesture
    snapshot = app.snapshot

    def guarded_poll():
        if getattr(app, '_physical01_fault', False): return
        connected = bool(app.bridge is not None and app.bridge.client is not None and app.bridge.client.isconnected())
        reason = gate.watch(connected)
        if reason:
            if mapping.state != 'RESTORED': restore(reason)
            app.gesture_armed = False
            return
        poll()

    def lab_snapshot():
        state = snapshot()
        state['physical01'] = gate.status()
        state['physical01']['recovery_fault'] = bool(getattr(app, '_physical01_fault', False))
        return state

    def factory(cfg, snapshot_fn, execute_fn):
        return LabBridge(cfg, snapshot_fn, execute_fn, gate, restore, app.lab_set_light,
                         app.lab_set_fan, app.lab_set_light_mode)

    app.poll_gesture, app.snapshot, app.Bridge = guarded_poll, lab_snapshot, factory
    app._physical01_installed = True
    print('PHYSICAL01 ARMED LOCALLY; mapping remains baseline until an authorized MQTT request')
    print('PHYSICAL01 SESSION', session_id)
    try:
        asyncio.run(app.run())
    finally:
        gate.armed = False
        restore('local_session_stopped')
