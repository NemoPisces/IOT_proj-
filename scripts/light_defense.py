"""Arm/release PIR protection or run an approved, evidence-gated light recovery."""
import argparse
import json
from pathlib import Path
import queue
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'ai-agent'))
from soar.engine import Engine
from soar.source import query_indexer
from soar import light_response as light


def validate_advice(engine,iid):
    from ai_agent.agent import validate_assessment
    from ai_agent.context import build_context,ref
    from ai_agent.reasoning import response_proposals
    paths=sorted((ROOT/'evidence/local/ai/reports').glob(iid+'-*.json'))
    if not paths:raise ValueError('actual_agent_report_required')
    if paths[-1].stat().st_size>300000:raise ValueError('agent_report_too_large')
    report=json.loads(paths[-1].read_text(encoding='utf-8'))
    if report.get('incident_id')!=iid or report.get('backend') not in ('ollama_agent','openai_agent') or report.get('fallback_reason'):
        raise ValueError('actual_agent_report_required')
    traces=report.get('investigation_trace',[])
    if not any(t.get('source')=='wazuh_indexer_tls_verified' for t in traces):
        raise ValueError('live_agent_investigation_required')
    refs={r for t in traces for r in t.get('result_evidence_refs',[])}
    row=engine.get(iid);evidence=json.loads(row['evidence'])
    assessment=validate_assessment(report.get('model_assessment'),refs,
        {ref('alert',evidence['document_id'])},rule_id=light.RULE)
    plans=response_proposals(assessment,build_context(row))
    if not any(p['soar_action']=='restore_light_auto' and p['executable_after_approval'] for p in plans):
        raise ValueError('validated_agent_light_recovery_proposal_required')
    return True


def publish(command):
    # Existing broker listener is bound to Windows loopback only. No credential
    # appears in process arguments, logs, UI or the attacker package.
    import paho.mqtt.client as mqtt
    credentials=json.loads((ROOT/'infrastructure/secrets/credentials.json').read_text())
    connected,acks=queue.Queue(),queue.Queue()
    client=mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,client_id='soar-light-recovery',protocol=mqtt.MQTTv5)
    client.username_pw_set('node-red',credentials['node-red'])
    client.on_connect=lambda c,u,f,r,p:connected.put(r.value)
    client.on_publish=lambda c,u,m,r,p:acks.put((m,r.value))
    client.connect('127.0.0.1',1884,20);client.loop_start()
    try:
        if connected.get(timeout=10)!=0:raise ValueError('recovery_mqtt_auth_failed')
        info=client.publish('lab/requests/node-red/esp32-s3-01',json.dumps(command),qos=1,retain=False)
        if info.rc!=0:raise ValueError('recovery_publish_not_enqueued')
        mid,code=acks.get(timeout=10)
        if mid!=info.mid or code!=0:raise ValueError('recovery_publish_not_authorized')
    finally:client.disconnect();client.loop_stop()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['status','arm','recover','release','confirm-impact','confirm-physical'])
    parser.add_argument('--incident');parser.add_argument('--operator')
    parser.add_argument('--approve',action='store_true')
    parser.add_argument('--analyst-override-reason',help='Human analyst decision; never represented as an AI recommendation')
    parser.add_argument('--baseline-observed',action='store_true',help='Operator explicitly observed normal PIR/lamp behavior before arming')
    args=parser.parse_args()
    if args.action!='status' and (not args.approve or not args.operator or not 1<=len(args.operator)<=80 or any(ord(c)<32 for c in args.operator)):
        parser.error('Explicit --approve and --operator required')
    engine=Engine(ROOT/'evidence/local/soar',object())
    try:
        if args.action=='status':result=light.load(engine)
        elif args.action=='arm':
            result=light.arm(engine,query_indexer,args.operator)
            if args.baseline_observed:
                result['physical_baseline_verified']=True
                result['physical_baseline_verification_source']='operator_observation'
                light.save(engine,result)
                engine.audit(result['id'],'light_baseline_operator_confirmed',operator=args.operator,
                    verification='human_observation_not_independent_lamp_sensor')
                engine.flush_audit()
        elif args.action=='release':result=light.release(engine,ROOT,args.operator)
        elif args.action=='recover':
            from ai_agent.context import valid_incident_id
            valid_incident_id(args.incident)
            valid=validate_advice(engine,args.incident) if not args.analyst_override_reason else False
            result=light.recover(engine,args.incident,query_indexer,publish,ROOT,args.operator,valid,
                analyst_override_reason=args.analyst_override_reason)
        elif args.action=='confirm-impact':
            session,_=light.verify(engine,args.incident,query_indexer)
            session['physical_impact_verified_by_operator']=args.operator
            light.save(engine,session)
            engine.audit(args.incident,'light_physical_impact_operator_confirmed',operator=args.operator,
                observation='lamp_stayed_off_during_pir_motion',verification='human_observation_not_independent_lamp_sensor')
            engine.flush_audit();result=session
        else:
            session=light.load(engine)
            if not session or session.get('incident')!=args.incident or session['status']!='restored_software_verified':
                raise ValueError('software_recovery_required_before_physical_confirmation')
            with engine.transaction():
                session['physical_recovery_verified_by_operator']=args.operator
                light.save(engine,session)
                engine.audit(args.incident,'light_physical_recovery_operator_confirmed',operator=args.operator,
                    verification='human_observation_not_independent_lamp_sensor')
            engine.flush_audit();result=session
        print(json.dumps(result,ensure_ascii=True))
    finally:engine.db.close()


if __name__=='__main__':main()
