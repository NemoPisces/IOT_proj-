"""Local analyst CLI. Sync proposes; execution requires explicit approval."""
import argparse
from datetime import datetime, timedelta, timezone
import getpass
import json
from pathlib import Path
import os
import uuid
import time

from soar.broker_policy import DockerBroker
from soar.engine import Engine
from soar.source import fetch_alerts

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sync = sub.add_parser('sync')
    sync.add_argument('--since', default=(datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat())
    watch = sub.add_parser('watch')
    watch.add_argument('--seconds', type=int, default=300)
    watch.add_argument('--interval', type=int, default=10)
    sub.add_parser('list')
    show = sub.add_parser('show')
    show.add_argument('incident')
    for name in ('dry-run', 'approve', 'execute'):
        command = sub.add_parser(name)
        command.add_argument('incident')
        command.add_argument('--action', choices=['restrict', 'restore'], default='restrict')
        if name == 'approve':
            command.add_argument('--reason', required=True)
            command.add_argument('--ttl', type=int, default=300)
            command.add_argument('--confirm-target', required=True,
                                 help='Type the exact allowlisted identity after reviewing the plan')
        if name == 'execute':
            command.add_argument('--approval-file', type=Path, required=True)
    rec = sub.add_parser('reconcile')
    rec.add_argument('incident')
    close = sub.add_parser('close')
    close.add_argument('incident')
    close.add_argument('--verification-note', required=True)
    review = sub.add_parser('close-review')
    review.add_argument('incident')
    review.add_argument('--verification-note', required=True)
    args = parser.parse_args()
    engine = Engine(ROOT/'evidence/local/soar', DockerBroker())
    def propose(hits):
        ids = []
        for hit in hits:
            iid = engine.ingest(hit)
            if iid is None:
                continue
            ids.append(iid)
            row = engine.get(iid)
            already = engine.db.execute("SELECT 1 FROM audit WHERE incident=? AND event_type='action_dry_run'", (iid,)).fetchone()
            if row['eligible'] and row['status']=='awaiting_approval' and not already:
                try:
                    engine.execute(iid, dry_run=True)
                except ValueError:
                    # Expired evidence remains for investigation; no action.
                    pass
        return ids
    try:
        if args.command == 'sync':
            ids = propose(fetch_alerts(args.since))
            output = {'incidents': [iid for iid in ids if iid], 'mode': 'propose_only_no_execution'}
        elif args.command == 'watch':
            if not 10 <= args.seconds <= 3600 or not 2 <= args.interval <= 60:
                raise ValueError('watch_duration_or_interval_out_of_bounds')
            # Fixed, bounded query window; >1000 matches stops explicitly.
            since = (datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat()
            deadline = time.monotonic()+args.seconds
            while True:
                ids = propose(fetch_alerts(since))
                engine.flush_audit()
                print(json.dumps({'matched_incidents': len(ids), 'mode':'dry_run_only'}), flush=True)
                remaining = deadline-time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(args.interval, remaining))
            output = {'status':'bounded_watch_finished','mode':'no_live_execution'}
        elif args.command == 'list':
            output = [dict(row) for row in engine.db.execute(
                'SELECT id,rule_id,device,actor,eligible,status FROM incidents ORDER BY alert_time DESC')]
        elif args.command == 'show':
            output = engine.get(args.incident)
            # ACL snapshots stay in the journal, not terminal output.
            output.pop('before_acl', None)
            output.pop('after_acl', None)
            output['timeline'] = [dict(row) for row in engine.db.execute(
                'SELECT timestamp,event_type,details FROM audit WHERE incident=? ORDER BY seq', (args.incident,))]
        elif args.command == 'dry-run':
            output = engine.execute(args.incident, action=args.action)
        elif args.command == 'approve':
            row = engine.get(args.incident)
            if args.confirm_target != row['actor']:
                raise ValueError('approval_target_confirmation_mismatch')
            token = engine.approve(args.incident, args.action, getpass.getuser(), args.reason, args.ttl)
            folder = engine.directory/'approvals'
            folder.mkdir(exist_ok=True)
            path = folder/(args.incident+'-'+args.action+'-'+uuid.uuid4().hex+'.json')
            fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as stream:
                json.dump({'incident': args.incident, 'action': args.action, 'token': token}, stream)
            output = {'approval_file': str(path), 'expires_in_seconds': args.ttl}
        elif args.command == 'execute':
            approval = json.loads(args.approval_file.read_text())
            if approval['incident'] != args.incident or approval['action'] != args.action:
                raise ValueError('approval_file_scope_mismatch')
            output = engine.execute(args.incident, args.action, approval['token'], dry_run=False)
        elif args.command == 'close-review':
            output = {'status': engine.close_review(args.incident, getpass.getuser(), args.verification_note)}
        elif args.command == 'close':
            output = {'status': engine.close_incident(args.incident, getpass.getuser(), args.verification_note)}
        else:
            output = {'status': engine.reconcile(args.incident)}
        print(json.dumps(output, indent=2))
    finally:
        engine.flush_audit()
        engine.db.close()


if __name__ == '__main__':
    main()
