"""Read-only deployment checks. Does not attack, publish commands or modify ACLs."""
from datetime import datetime, timezone, timedelta
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import urllib.request
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'ai-agent'))
from ai_agent.ollama_client import OllamaClient
from soar.source import query_indexer


def check(allow_ui_worktree_change=False):
    names=['hybrid-iot-security-mosquitto-1','hybrid-iot-security-collector-1',
        'hybrid-iot-security-command-gateway-1','hybrid-iot-sensor-suricata-1',
        'hybrid-iot-siem-wazuh.manager-1','hybrid-iot-siem-wazuh.indexer-1',
        'hybrid-iot-siem-wazuh.dashboard-1','hybrid-iot-ai-ollama-1']
    proc=subprocess.run(['docker','inspect']+names,capture_output=True,timeout=20,check=True)
    containers=json.loads(proc.stdout);states={item['Name'].lstrip('/'):item for item in containers}
    services=[{'name':name,'running':states[name]['State']['Running'],
        'health':states[name]['State'].get('Health',{}).get('Status','not_configured')} for name in names]
    broker=states[names[0]]
    namespace=states[names[3]]['HostConfig']['NetworkMode']
    broker_ns=subprocess.check_output(['docker','exec',names[0],'readlink','/proc/1/ns/net'],text=True,timeout=10).strip()
    sensor_ns=subprocess.check_output(['docker','exec',names[3],'readlink','/proc/1/ns/net'],text=True,timeout=10).strip()
    sensor_attached=namespace=='container:'+broker['Id'] and broker_ns==sensor_ns
    # PID files can survive Docker restarts and collide with unrelated processes.
    process_names=subprocess.check_output(['docker','exec',names[4],'ps','-eo','comm='],text=True,timeout=10).split()
    analysisd_running='wazuh-analysisd' in process_names
    recent=query_indexer({'size':1,'sort':[{'timestamp':'desc'}],
        '_source':['timestamp','rule.id'], 'query':{'range':{'timestamp':{'gte':'now-2m'}}}})['hits']['hits']
    siem_health={'analysisd_process_running':analysisd_running,'indexed_event_within_2_minutes':bool(recent)}
    since=(datetime.fromisoformat(states[names[2]]['State']['StartedAt'].replace('Z','+00:00'))-timedelta(seconds=5)).isoformat()
    hits=query_indexer({'size':1,'sort':[{'timestamp':'desc'}],'query':{'bool':{'filter':[
        {'term':{'rule.id':'110193'}},{'term':{'location':'/gateway/events.ndjson'}},
        {'range':{'timestamp':{'gte':since}}}]}}})['hits']['hits']
    gateway_pipeline={'current_container_connection_event_indexed':bool(hits),
        'proof_kind':'real_gateway_operational_event; not an attack'}
    if hits:gateway_pipeline.update(index=hits[0]['_index'],document_id=hits[0]['_id'],timestamp=hits[0]['_source']['timestamp'])
    with urllib.request.urlopen('http://127.0.0.1:8765/api/phys/state',timeout=15) as response:
        dashboard=json.load(response)
    unchanged={name:(ROOT/'esp32'/name).read_bytes()==(ROOT/'deployment/thonny'/name).read_bytes()
        for name in ('main.py','mqtt_bridge.py','command_policy.py','web_ui.py')}
    model=OllamaClient();model_installed=model.installed()
    report={'agent_model':{'name':model.model,'installed':model_installed,'digest':getattr(model,'model_digest',None)},'created_utc':datetime.now(timezone.utc).isoformat(),'mode':'read_only_defender_readiness',
        'services':services,'sensor_attached_to_actual_broker_namespace':sensor_attached,
        'gateway_wazuh_pipeline':gateway_pipeline,'siem_health':siem_health,'monitor':dashboard.get('monitor'),
        'fresh_device_telemetry':dashboard.get('device',{}).get('state_is_current') is True,
        'firmware_source_matches_prepared_bundle':unchanged,
        'ui_worktree_change_explicitly_allowed':allow_ui_worktree_change,
        'ui_source_is_not_uploaded_by_this_check':True,
        'firmware_source_sha256':{name:hashlib.sha256((ROOT/'esp32'/name).read_bytes()).hexdigest() for name in unchanged},
        'kali_attack_tests':'NOT_RUN','no_actuator_command_sent':True}
    report['ready_for_kali_test']=(all(s['running'] and s['health'] not in ('unhealthy','starting') for s in services)
        and analysisd_running and bool(recent) and model_installed and sensor_attached and bool(hits) and report['fresh_device_telemetry']
        and (all(unchanged.values()) or (allow_ui_worktree_change and all(unchanged[n] for n in ('main.py','mqtt_bridge.py','command_policy.py')))) and bool(dashboard.get('monitor',{}).get('running'))
        and dashboard.get('monitor',{}).get('error') is None)
    folder=ROOT/'.local-deploy/validation/defense';folder.mkdir(parents=True,exist_ok=True)
    (folder/'readiness.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allow-ui-worktree-change',action='store_true',help='Explicitly separate approved Smart Home UI editing from unchanged IoT control/runtime checks; never uploads files')
    args=parser.parse_args()
    report=check(args.allow_ui_worktree_change);print(json.dumps(report,indent=2))
    raise SystemExit(0 if report['ready_for_kali_test'] else 1)
