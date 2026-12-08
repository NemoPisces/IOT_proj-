"""SQLite incident journal, one-use approvals, dry-run and guarded rollback."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import time
import uuid

from soar.network import normalize_hit, SIGNATURES
from soar.broker_policy import TARGETS, digest, restricted_acl

RULES = {'110200':'light_policy_violation','110190':'gateway_replay_rejected','110170':'network_connection_burst','110171':'plaintext_command_observed','110101': 'mqtt_publish_denied', '110103': 'device_timeout',
         '110104': 'telemetry_integrity_anomaly', '110107': 'gateway_request_rejected',
         '110108': 'availability', '110130': 'gesture_mapping_request_accepted',
         '110140': 'gateway_privilege_escalation_forwarded',
         '110150': 'replay_attempt_detected', '110160': 'device_code_integrity_mismatch'}


def device_integrity_evidence(data):
    payload = data.get('payload', {})
    return (data.get('source') == 'host_integrity' and data.get('device_id') == 'esp32-s3-01'
        and data.get('identity_basis') == 'verified_host_hmac'
        and payload.get('verification_method') == 'usb_host_readback'
        and isinstance(payload.get('changed_files'), list) and bool(payload['changed_files'])
        and set(payload['changed_files']) <= {'main.py', 'mqtt_bridge.py', 'command_policy.py'})


class Engine:
    def __init__(self, directory, backend, clock=time.time):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.backend, self.clock = backend, clock
        self.db = sqlite3.connect(self.directory/'incidents.sqlite3', timeout=10, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.executescript('''
          CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY, alert_key TEXT UNIQUE, rule_id TEXT, device TEXT,
            actor TEXT, eligible INTEGER, status TEXT, alert_time REAL,
            evidence TEXT, container TEXT, before_acl TEXT, after_acl TEXT);
          CREATE TABLE IF NOT EXISTS approvals (
            token_hash TEXT PRIMARY KEY, incident TEXT, action TEXT, expires REAL,
            expected_hash TEXT, operator TEXT, reason TEXT, used INTEGER DEFAULT 0);
          CREATE TABLE IF NOT EXISTS audit (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE,
            timestamp TEXT, incident TEXT, event_type TEXT, details TEXT, exported INTEGER DEFAULT 0);
        ''')

    @contextmanager
    def transaction(self):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            yield
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def audit(self, incident, kind, **details):
        self.db.execute('INSERT INTO audit(event_id,timestamp,incident,event_type,details) VALUES(?,?,?,?,?)',
            (uuid.uuid4().hex, datetime.fromtimestamp(self.clock(), timezone.utc).isoformat(),
             incident, kind, json.dumps(details, allow_nan=False)))

    def flush_audit(self):
        # SQLite is authoritative. NDJSON is an at-least-once SIEM projection;
        # a crash after fsync may duplicate event_id, never justify another action.
        import os
        with self.transaction():
            rows = self.db.execute('SELECT * FROM audit WHERE exported=0 ORDER BY seq').fetchall()
            with (self.directory/'audit.ndjson').open('a', encoding='utf-8') as stream:
                for row in rows:
                    event = {'schema_version': 1, 'source': 'soar', 'event_id': row['event_id'],
                        'collected_at': row['timestamp'], 'event_type': row['event_type'],
                        'correlation_id': row['incident'], 'payload': json.loads(row['details'])}
                    stream.write(json.dumps(event, allow_nan=False)+'\n')
                stream.flush()
                os.fsync(stream.fileno())
            self.db.execute('UPDATE audit SET exported=1 WHERE exported=0')

    def ingest(self, hit):
        # CLI only calls this with HTTPS-verified Indexer search results.
        if not isinstance(hit, dict) or not str(hit.get('_index', '')).startswith('wazuh-alerts-'):
            raise ValueError('untrusted_alert_envelope')
        hit=normalize_hit(hit)
        src = hit.get('_source', {})
        rule = str(src.get('rule', {}).get('id'))
        data = src.get('data', {})
        if rule not in RULES:
            return None
        if (src.get('manager', {}).get('name') != 'wazuh.manager' or
            src.get('agent', {}).get('id') != '000' or src.get('location') != ('/soar/audit.ndjson' if rule=='110200' else '/sensor/eve.json' if rule in SIGNATURES else '/gateway/events.ndjson' if rule in ('110107','110190') else '/iot/events.ndjson')):
            raise ValueError('unexpected_producer')
        if not isinstance(data, dict) or data.get('event_type') != RULES[rule] or data.get('test_fixture') in (True, 'true'):
            raise ValueError('rule_evidence_mismatch')
        if data.get('source')=='mosquitto' and data.get('historical_broker_event') in (True,'true'):
            return None
        stamp = datetime.fromisoformat(src['timestamp'].replace('Z', '+00:00'))
        if rule == '110190':
            if (data.get('source') != 'command_gateway' or data.get('identity_basis') != 'mqtt_acl_request_topic'
                or data.get('payload', {}).get('reason') != 'duplicate'):
                raise ValueError('untrusted_gateway_evidence')
            original = datetime.fromisoformat(str(data.get('collected_at', '')).replace('Z','+00:00'))
            if original.tzinfo is None or abs((stamp-original).total_seconds()) > 120:
                return None
        if rule == '110107':
            if (data.get('source') != 'command_gateway' or
                data.get('identity_basis') != 'mqtt_acl_request_topic' or
                data.get('device_id') != 'plug-01' or
                data.get('payload', {}).get('reason') != 'rate_limited'):
                raise ValueError('untrusted_command_flood_evidence')
        if data.get('source')=='mosquitto' and data.get('broker_timestamp'):
            original=datetime.fromisoformat(data['broker_timestamp'].replace('Z','+00:00'))
            if original.tzinfo is None:raise ValueError('untrusted_broker_event_time')
            if (stamp-original).total_seconds()>120:return None
        if stamp.tzinfo is None or not -5 <= self.clock()-stamp.timestamp() <= 86400:
            raise ValueError('stale_or_future_alert')
        identity = hit.get('_id')
        if not isinstance(identity, str) or not 1 <= len(identity) <= 256:
            raise ValueError('missing_alert_id')
        actor = None
        payload = data.get('payload', {})
        if not isinstance(payload, dict):
            raise ValueError('invalid_evidence_payload')
        if (rule == '110101' and data.get('source') == 'mosquitto' and
            data.get('identity_basis') == 'local_broker_log' and
            payload.get('identity_basis') == 'broker_username_as_clientid'):
            actor = payload.get('actor_id')
        # SC-PHYSICAL-01: attacker identity is bound by the broker ACL topic, not
        # self-declared. Only intervening actions are containment-eligible; a
        # responder restore (or any non-attacker action) stays review-only.
        if (rule == '110130' and data.get('source') == 'device' and
            data.get('device_source') == 'gesture_lab' and
            data.get('identity_basis') == 'topic_acl_namespace' and
            payload.get('identity_basis') == 'broker_acl_protected_topic' and
            payload.get('action') in ('suppress_light', 'invert_near_far')):
            actor = payload.get('actor_id')
        # SC-PHYSICAL-01 gateway confused-deputy: the containment target is the ORIGINAL
        # under-privileged caller (actor_origin), bound by the request's broker ACL topic,
        # never the forwarding service identity. Only a genuine over-privileged forward
        # (device_source gateway_lab, a service forwarder, a light action) is eligible.
        if (rule == '110140' and data.get('source') == 'device' and
            data.get('device_source') == 'gateway_lab' and
            data.get('identity_basis') == 'topic_acl_namespace' and
            payload.get('identity_basis') == 'broker_acl_protected_topic' and
            isinstance(payload.get('forwarded_service_identity'), str) and
            payload.get('requested_action') in ('set_light', 'set_light_mode')):
            actor = payload.get('actor_origin')
        # SC-REPLAY-01: a replayed caller request the gateway re-minted and relayed. Containment
        # target is the original caller (actor_origin), bound by the broker ACL topic.
        if (rule == '110150' and data.get('source') == 'device' and
            data.get('device_source') == 'gateway_lab' and
            data.get('identity_basis') == 'topic_acl_namespace' and
            payload.get('identity_basis') == 'broker_acl_protected_topic' and
            isinstance(payload.get('forwarded_service_identity'), str) and
            isinstance(payload.get('original_request_id'), str)):
            actor = payload.get('actor_origin')
        if (rule == '110160' and device_integrity_evidence(data)):
            actor = 'esp32-s3-01'
        # KB4 sensor spoofing / false data injection: a virtual device's own telemetry crossed
        # physical plausibility bounds, flagged by the read-only collector (not a device self-claim).
        # Containment target is the device identity that emitted the implausible telemetry; the broker
        # binds that identity via use_username_as_clientid, so the broker account == device_id.
        if (rule == '110104' and data.get('source') == 'collector' and
            isinstance(data.get('device_id'), str) and
            isinstance(payload.get('reasons'), list) and payload.get('reasons')):
            actor = data.get('device_id')
        if actor == 'esp32-s3-01' and rule != '110160':
            actor = None
        if not isinstance(actor, str) or actor not in TARGETS:
            actor = None
        device = data.get('device_id')
        if rule=='110200':
            if data.get('source')!='soar' or payload.get('device_id')!='esp32-s3-01':
                raise ValueError('untrusted_light_policy_producer')
            recorded=self.db.execute('SELECT 1 FROM audit WHERE event_id=? AND event_type=?',
                (data.get('event_id'),'light_policy_violation')).fetchone()
            if not recorded:raise ValueError('light_policy_journal_required')
            device='esp32-s3-01'
        if device == 'null':
            device = None
        if device is not None and (not isinstance(device, str) or len(device) > 80):
            raise ValueError('invalid_device_identity')
        key = hashlib.sha256((hit['_index']+'\0'+identity).encode()).hexdigest()
        eligible = actor is not None and self.clock()-stamp.timestamp() <= 600
        with self.transaction():
            old = self.db.execute('SELECT id FROM incidents WHERE alert_key=?', (key,)).fetchone()
            if old:
                return old['id']
            iid = uuid.uuid4().hex
            evidence = {'index': hit['_index'], 'document_id': identity,
                        'wazuh_alert_id': src.get('id'), 'source_event_id': data.get('event_id'),
                        'correlation_id': data.get('correlation_id')}
            self.db.execute('INSERT INTO incidents(id,alert_key,rule_id,device,actor,eligible,status,alert_time,evidence) VALUES(?,?,?,?,?,?,?,?,?)',
                (iid, key, rule, device, actor, int(eligible),
                 'awaiting_approval' if eligible else 'review_required', stamp.timestamp(), json.dumps(evidence)))
            self.audit(iid, 'incident_created', rule_id=rule, actor=actor, evidence=evidence)
            self.audit(iid, 'response_eligibility_assessed' if eligible else 'analyst_review_required',
                       available_action='restrict_lab_identity' if eligible else 'investigate', target=actor)
        return iid

    def get(self, iid):
        row = self.db.execute('SELECT * FROM incidents WHERE id=?', (iid,)).fetchone()
        if row is None:
            raise ValueError('unknown_incident')
        return dict(row)

    def close_review(self, iid, operator, note):
        if not operator or not isinstance(note,str) or not 5<=len(note)<=300 or any(ord(c)<32 for c in note):
            raise ValueError('invalid_review_note')
        with self.transaction():
            row=self.get(iid)
            if row['status'] not in ('review_required','awaiting_approval'):
                raise ValueError('review_closure_not_eligible')
            completed=self.db.execute("SELECT 1 FROM audit WHERE incident=? AND event_type IN ('evidence_collection_completed','network_collection_completed')",(iid,)).fetchone()
            if not completed: raise ValueError('actual_soar_evidence_collection_required')
            self.db.execute("UPDATE incidents SET status='closed',eligible=0 WHERE id=?",(iid,))
            self.audit(iid,'review_closed',operator=operator,note=note,
                verification='analyst_review_of_collected_evidence',physical_recovery_asserted=False)
        return 'closed'

    def plan(self, iid, action):
        row = self.get(iid)
        if action not in ('restrict', 'restore') or not row['eligible'] or row['actor'] not in TARGETS:
            raise ValueError('action_or_target_not_eligible')
        container, current = self.backend.read()
        if action == 'restrict':
            if row['status'] not in ('awaiting_approval', 'action_failed') or self.clock()-row['alert_time'] > 600:
                raise ValueError('containment_requires_fresh_reviewed_alert')
            candidate = restricted_acl(current, row['actor'])
        else:
            if row['rule_id']=='110160' and not self.db.execute("SELECT 1 FROM audit WHERE incident=? AND event_type='usb_recovery_verified'", (iid,)).fetchone():
                raise ValueError('usb_recovery_verification_required_before_acl_restore')
            if row['status'] != 'contained_pending_verification' or container != row['container']:
                raise ValueError('restore_not_eligible_or_broker_recreated')
            if digest(current) != digest(row['after_acl']):
                raise ValueError('policy_changed_manual_reconciliation_required')
            candidate = row['before_acl']
        return row, container, current, candidate

    def rejected(self, iid):
        return bool(self.db.execute("SELECT 1 FROM audit WHERE incident=? AND event_type='approval_rejected'", (iid,)).fetchone())

    def reject(self, iid, operator, reason):
        """Record an operator's decision NOT to respond. Final for this incident: later approval is refused."""
        if not operator or not isinstance(reason, str) or not 5 <= len(reason) <= 300 or any(ord(c) < 32 for c in reason):
            raise ValueError('invalid_rejection_reason')
        with self.transaction():
            row = self.get(iid)
            if row['status'] == 'closed':
                raise ValueError('incident_already_closed')
            if self.rejected(iid):
                raise ValueError('response_already_rejected')
            self.audit(iid, 'approval_rejected', operator=operator, reason=reason, status_at_decision=row['status'],
                       decision='no_response_executed')
        return 'rejected'

    def approve(self, iid, action, operator, reason, ttl=300):
        if self.rejected(iid):
            raise ValueError('operator_rejected_response_for_this_incident')
        if not isinstance(reason, str) or not 5 <= len(reason) <= 300 or any(ord(c)<32 for c in reason):
            raise ValueError('invalid_approval_reason')
        if not 30 <= ttl <= 600 or not operator:
            raise ValueError('invalid_approval_lifetime_or_operator')
        with self.transaction():
            row, container, current, candidate = self.plan(iid, action)
            token = secrets.token_urlsafe(32)
            self.db.execute('INSERT INTO approvals(token_hash,incident,action,expires,expected_hash,operator,reason) VALUES(?,?,?,?,?,?,?)',
                (digest(token), iid, action, self.clock()+ttl, digest(container+'\0'+current), operator, reason))
            self.audit(iid, 'approval_granted', action=action, target=row['actor'], operator=operator,
                       reason=reason, expires=self.clock()+ttl, policy_hash=digest(current))
        return token

    def execute(self, iid, action='restrict', token=None, dry_run=True):
        try:
            return self._execute(iid, action, token, dry_run)
        except ValueError as exc:
            with self.transaction():
                self.audit(str(iid)[:80], 'action_rejected',
                           action=action if action in ('restrict', 'restore') else 'invalid',
                           reason=str(exc)[:120])
            raise

    def _execute(self, iid, action='restrict', token=None, dry_run=True):
        with self.transaction():
            row = self.get(iid)
            if ((action == 'restrict' and row['status'] == 'contained_pending_verification') or
                (action == 'restore' and row['status'] == 'restored_pending_verification')):
                actual_container, actual_acl = self.backend.read()
                expected_acl = row['after_acl'] if action == 'restrict' else row['before_acl']
                if actual_container != row['container'] or digest(actual_acl) != digest(expected_acl):
                    raise ValueError('recorded_outcome_changed_reconcile_required')
                return {'status': row['status'], 'idempotent': True}
            row, container, current, candidate = self.plan(iid, action)
            if dry_run:
                self.audit(iid, 'action_dry_run', action=action, target=row['actor'],
                           before_sha256=digest(current), after_sha256=digest(candidate))
                return {'dry_run': True, 'action': action, 'target': row['actor'], 'requires_approval': True}
            approval = self.db.execute('SELECT * FROM approvals WHERE token_hash=?', (digest(token or ''),)).fetchone()
            if (not approval or approval['used'] or approval['incident'] != iid or approval['action'] != action or
                approval['expires'] <= self.clock() or not hmac.compare_digest(
                    approval['expected_hash'], digest(container+'\0'+current))):
                raise ValueError('approval_missing_expired_used_or_scope_changed')
            if self.db.execute("SELECT 1 FROM incidents WHERE id!=? AND status='executing'", (iid,)).fetchone():
                raise ValueError('another_action_in_progress')
            self.db.execute('UPDATE approvals SET used=1 WHERE token_hash=?', (digest(token),))
            if action == 'restrict':
                self.db.execute('UPDATE incidents SET container=?,before_acl=?,after_acl=? WHERE id=?',
                                (container, current, candidate, iid))
            self.db.execute("UPDATE incidents SET status='executing' WHERE id=?", (iid,))
            self.audit(iid, 'action_started', action=action, target=row['actor'], container=container,
                       before_sha256=digest(current), after_sha256=digest(candidate))
        try:
            self.backend.replace(container, digest(current), candidate)
        except Exception:
            with self.transaction():
                self.db.execute("UPDATE incidents SET status='reconciliation_required' WHERE id=?", (iid,))
                self.audit(iid, 'action_failed', action=action, outcome='uncertain_reconcile_before_retry')
            raise
        with self.transaction():
            status = 'contained_pending_verification' if action == 'restrict' else 'restored_pending_verification'
            self.db.execute('UPDATE incidents SET status=? WHERE id=?', (status, iid))
            self.audit(iid, 'action_completed', action=action, target=row['actor'], status=status,
                       verification='policy_hash_only_requires_mqtt_probe')
        return {'status': status, 'action': action}

    def reconcile(self, iid):
        with self.transaction():
            row = self.get(iid)
            if row['status'] not in ('executing', 'reconciliation_required', 'contained_pending_verification'):
                raise ValueError('nothing_to_reconcile')
            container, current = self.backend.read()
            if container != row['container']:
                status = 'broker_recreated_manual_review'
            elif digest(current) == digest(row['after_acl']):
                status = 'contained_pending_verification'
            elif digest(current) == digest(row['before_acl']):
                status = 'restored_pending_verification'
            else:
                status = 'policy_conflict_manual_review'
            self.db.execute('UPDATE incidents SET status=? WHERE id=?', (status, iid))
            self.audit(iid, 'action_reconciled', status=status)
        return status

    def close_incident(self, iid, operator, verification_note):
        if not operator or not 10 <= len(verification_note) <= 500 or any(ord(c)<32 for c in verification_note):
            raise ValueError('analyst_verification_required')
        with self.transaction():
            row = self.get(iid)
            if row['status'] == 'closed':
                return 'closed'
            if row['status'] == 'restored_pending_verification':
                container, current = self.backend.read()
                if container != row['container'] or digest(current) != digest(row['before_acl']):
                    raise ValueError('recovery_policy_not_verified')
            elif row['status'] != 'review_required':
                raise ValueError('incident_not_ready_for_closure')
            self.db.execute("UPDATE incidents SET status='closed' WHERE id=?", (iid,))
            self.audit(iid, 'incident_closed', operator=operator,
                       verification_note=verification_note, evidence_basis='local_analyst_attestation_and_policy_hash')
        return 'closed'
