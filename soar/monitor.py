"""Continuous Wazuh ingestion and advisory analysis; never approves containment."""
from datetime import datetime,timedelta,timezone
import json
import threading
import time

from soar.engine import Engine
from soar.source import fetch_alerts,query_indexer
from soar.network_response import collect

ANALYZE_RULES={'110200','110190','110101','110140','110130','110150','110170','110171'}


class Monitor:
    def __init__(self,root,controller,interval=10,namespace_check=None):
        self.root,self.controller,self.interval=root,controller,interval
        self.namespace_check=namespace_check
        self.stop=threading.Event();self.queue=[]
        self.state={'running':False,'last_sync':None,'error':None,'pending_analysis':0,
            'automatic_containment':False}

    def recover_pending(self):
        """Resume recent real cases after restart; never retry old history indefinitely."""
        engine=Engine(self.root/'evidence/local/soar',object())
        groups={}
        try:
            rows=engine.db.execute("SELECT id,rule_id,device,actor,alert_time FROM incidents WHERE rule_id IN ('110101','110190','110200') AND status!='closed' AND alert_time>=? ORDER BY alert_time DESC",(time.time()-900,)).fetchall()
            for row in rows:
                report=self.controller.phys_report(row['id']) or {}
                if report.get('backend') in ('ollama_agent','openai_agent') and not report.get('fallback_reason'):continue
                if engine.db.execute("SELECT 1 FROM audit WHERE incident=? AND event_type='analysis_retry_queued'",(row['id'],)).fetchone():continue
                key=(row['rule_id'],row['device'],row['actor'])
                previous=groups.get(key)
                if previous and abs(row['alert_time']-previous[1])<=120:
                    engine.audit(row['id'],'analysis_grouped',analysis_incident=previous[0],reason='recent_pending_same_scope_after_restart')
                elif len(self.queue)<16:
                    self.queue.append(row['id']);groups[key]=(row['id'],row['alert_time'])
                    engine.audit(row['id'],'analysis_retry_queued',reason='recent_case_without_valid_model_report_after_restart')
            engine.flush_audit()
            self.state.update(pending_analysis=len(self.queue),queued_incidents=list(self.queue))
        finally:engine.db.close()

    def sync_once(self):
        if self.namespace_check is not None:
            try:
                self.state['sensor_namespace']=self.namespace_check()
                self.state['sensor_namespace_error']=None
            except Exception as exc:
                # A failed IDS health check must not stop MQTT/Wazuh ingestion.
                self.state['sensor_namespace_error']=type(exc).__name__
        engine=Engine(self.root/'evidence/local/soar',object())
        try:
            from soar.light_response import observe
            try:
                observe(engine,query_indexer)
                self.state['light_policy_error']=None
            except Exception as exc:
                self.state['light_policy_error']=str(exc) if isinstance(exc,ValueError) else type(exc).__name__
            since=(datetime.now(timezone.utc)-timedelta(seconds=120)).isoformat()
            existing={r[0] for r in engine.db.execute('SELECT id FROM incidents')}
            batches={}
            for hit in fetch_alerts(since):
                iid=engine.ingest(hit)
                if iid and iid not in existing:
                    existing.add(iid)
                    rule=str(hit['_source']['rule']['id'])
                    if rule in ANALYZE_RULES:
                        row=engine.get(iid);data=hit['_source'].get('data',{})
                        scope=row['actor'] or ('node-red' if rule=='110190' else data.get('src_ip') if rule in ('110170','110171') else iid)
                        key=(rule,row['device'],scope)
                        batches.setdefault(key,[]).append(iid)
            for members in batches.values():
                primary=members[-1]
                if len(self.queue)<32:
                    self.queue.append(primary)
                    for related in members[:-1]:
                        engine.audit(related,'analysis_grouped',analysis_incident=primary,
                            reason='same_rule_and_verified_scope_in_one_sync; alerts retained individually')
                else:
                    engine.audit(primary,'analysis_queue_full',reason='manual_analysis_required')
            engine.flush_audit()
            self.state.update(last_sync=datetime.now(timezone.utc).isoformat(),error=None)
        finally:engine.db.close()
        if self.queue and not self.controller.ai_job['active']:
            iid=self.queue.pop(0)
            def analyze():
                self.controller.run_fixed([str(self.root/'scripts/snapshot_ai_context.py'),iid])
                self.controller.run_fixed([str(self.root/'scripts/analyze_incident.py'),iid])
                self.controller.run_fixed([str(self.root/'scripts/collect_defense_evidence.py'),iid,'--from-agent'])
            try:
                self.controller.launch('phys_analyze',analyze)
                self.controller.ai_job['incident']=iid
            except ValueError:self.queue.insert(0,iid)
        self.state['pending_analysis']=len(self.queue)
        self.state['queued_incidents']=list(self.queue)

    def run(self):
        self.state['running']=True
        try:
            while not self.stop.is_set():
                try:self.sync_once()
                except Exception as exc:self.state['error']=type(exc).__name__
                self.stop.wait(self.interval)
        finally:self.state['running']=False
