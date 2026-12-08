"""Separate lab bridge; production mqtt_bridge.py and command validation stay unchanged."""
import json
import asyncio
from mqtt_bridge import Bridge as ProductionBridge, unix_time
from command_policy import validate
from physical01_policy import REQUEST, RESTORE, FORWARD, ROLES
from lab_physical01 import BASELINE, INVERTED, checksum


class LabBridge(ProductionBridge):
    def __init__(self, cfg, snapshot, execute, gate, restore, set_light=None, set_fan=None,
                 set_light_mode=None):
        super().__init__(cfg, snapshot, execute)
        self.gate, self.restore_mapping = gate, restore
        self.set_light_exec, self.set_fan_exec = set_light, set_fan
        self.set_light_mode_exec = set_light_mode

    async def lab_state_reporter(self):
        while True:
            if self.client.isconnected():
                try: await self.publish('state', 'state', self.snapshot(), retain=True)
                except OSError: pass
            await asyncio.sleep(5)

    async def reporter(self):
        task = asyncio.create_task(self.lab_state_reporter())
        try: await super().reporter()
        finally: task.cancel()

    async def on_up(self):
        while True:
            await self.client.up.wait()
            self.client.up.clear()
            for topic in (self.prefix + '/commands', REQUEST, RESTORE, FORWARD):
                await self.client.subscribe(topic, 1)
            await self.publish('status', 'availability', {'status': 'ONLINE', 'boot_id': self.boot_id}, retain=True)
            await self.publish('state', 'state', self.snapshot(), retain=True)

    async def messages(self):
        async for topic, raw, retained in self.client.queue:
            topic = topic.decode() if isinstance(topic, bytes) else topic
            if topic in ROLES:
                try:
                    data = self.gate.apply(raw, topic, retained, unix_time(), self.boot_id, self.client.isconnected())
                    cid = data['request_id']
                    self.emit('gesture_mapping_request_accepted', data, 'gesture_lab', cid)
                    if data['action'] == 'restore_baseline':
                        self.restore_mapping('approved_responder_request', cid, data['actor_id'])
                    elif data['action'] == 'set_light':
                        if self.set_light_exec is not None:
                            self.set_light_exec(data['requested_on'], cid, data['actor_id'])
                    elif data['action'] == 'set_fan':
                        if self.set_fan_exec is not None:
                            self.set_fan_exec(data['fan'], data['requested_on'], cid, data['actor_id'])
                    elif data['action'] == 'set_light_mode':
                        if self.set_light_mode_exec is not None:
                            self.set_light_mode_exec(data['requested_mode'], cid, data['actor_id'])
                    elif data['action'] == 'suppress_light':
                        self.emit('light_suppression_changed', dict(data,
                            mapping_integrity_status='DEVIATION', suppressed_output='light'),
                            'gesture_lab', cid)
                    else:
                        fields = dict(data)
                        fields.update(mapping_version='near-far-inverted-v1',
                            mapping_checksum=checksum(INVERTED), baseline_checksum=checksum(BASELINE),
                            mapping_integrity_status='DEVIATION', duration_seconds=self.gate.mapping.duration)
                        self.emit('gesture_mapping_changed', fields, 'gesture_lab', cid)
                    await self.publish('state', 'state', self.snapshot(), 'gesture_lab', cid, True)
                except (ValueError, TypeError, KeyError) as exc:
                    # Do not copy arbitrary request text or claimed actor into evidence.
                    self.emit('gesture_mapping_request_rejected', {'scenario_id': 'SC-PHYSICAL-01',
                        'actor_id': ROLES[topic], 'identity_basis': 'broker_acl_protected_topic',
                        'reason': str(exc)[:80], 'lab_simulation': True}, 'gesture_lab', result='rejected')
                continue
            if topic != self.prefix + '/commands': continue
            cid = None
            try:
                command = validate(raw, retained, self.boot_id, unix_time())
                cid = command['command_id']
                if not self.replay.accept(cid):
                    self.emit('command_duplicate', {}, 'mqtt', cid, 'ignored')
                    continue
                self.execute(command)
                self.emit('command_executed', {'action': command['action'], 'actor_id': command['actor_id']}, 'mqtt', cid)
                await self.publish('state', 'state', self.snapshot(), 'mqtt', cid, True)
            except (ValueError, TypeError, KeyError):
                self.emit('command_rejected', {'reason': 'invalid_expired_duplicate_or_policy'}, 'mqtt', cid, 'rejected')
