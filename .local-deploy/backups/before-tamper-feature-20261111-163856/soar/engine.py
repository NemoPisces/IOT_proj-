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

from soar.broker_policy import TARGETS, digest, restricted_acl

RULES = {'110101': 'mqtt_publish_denied', '110103': 'device_timeout',
         '110104': 'telemetry_integrity_anomaly', '110107': 'command_executed',
         '110108': 'availability', '110130': 'gesture_mapping_request_accepted',
         '110140': 'gateway_privilege_escalation_forwarded',
         '110150': 'replay_attempt_detected'}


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
        src = hit.get('_source', {})
        rule = str(src.get('rule', {}).get('id'))
        data = src.get('data', {})
        if rule not in RULES:
            return None
        if (src.get('manager', {}).get('name') != 'wazuh.manager' or
            src.get('agent', {}).get('id') != '000' or src.get('location') != '/iot/events.ndjson'):
            raise ValueError('unexpected_producer')
        if not isinstance(data, dict) or data.get('event_type') != RULES[rule] or data.get('test_fixture') in (True, 'true'):
            raise ValueError('rule_evidence_mismatch')
        stamp = datetime.fromisoformat(src['timestamp'].replace('Z', '+00:00'))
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
        if not isinstance(actor, str) or actor not in TARGETS:
            actor = None
        device = data.get('device_id')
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
            self.audit(iid, 'action_proposed' if eligible else 'analyst_review_required',
                       action='restrict_lab_identity' if eligible else 'investigate', target=actor)
        return iid

    def get(self, iid):
        row = self.db.execute('SELECT * FROM incidents WHERE id=?', (iid,)).fetchone()
        if row is None:
            raise ValueError('unknown_incident')
        return dict(row)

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
            if row['status'] != 'contained_pending_verification' or container != row['container']:
                raise ValueError('restore_not_eligible_or_broker_recreated')
            if digest(current) != digest(row['after_acl']):
                raise ValueError('policy_changed_manual_reconciliation_required')
            candidate = row['before_acl']
        return row, container, current, candidate

    def approve(self, iid, action, operator, reason, ttl=300):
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
