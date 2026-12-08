from pathlib import Path
import json,yaml
root=Path.cwd(); dest=root/'.local-deploy'; dest.mkdir(exist_ok=True)
statefile=dest/'deployment.json'
if statefile.exists(): state=json.loads(statefile.read_text())
else:
    state={'volume_prefix':'hybrid-iot-full-20261111','mqtt_lan_ip':'192.168.100.180'}
    statefile.write_text(json.dumps(state,indent=2))
p=state['volume_prefix']
core={'volumes':{v:{'name':f'{p}_{v}'} for v in ['broker_data','broker_logs','collector_data']}}
(dest/'core.override.yml').write_text(yaml.safe_dump(core))
base=yaml.safe_load((root/'infrastructure/wazuh/local/compose.yml').read_text())
siem={'volumes':{v:{'name':f'{p}_{v}'} for v in base['volumes']}}
(dest/'siem.override.yml').write_text(yaml.safe_dump(siem))
models=(root/'evidence/local/ai/runtime/models').as_posix()
(dest/'ai.override.yml').write_text('services:\n  ollama:\n    gpus: !reset []\n    environment:\n      OLLAMA_MODELS: /models\n    volumes:\n      - "'+models+':/models"\nvolumes:\n  ollama_models:\n    name: '+p+'_ollama_models\n')
for sub in ['evidence/local/phase5/live','evidence/local/soar']:(root/sub).mkdir(parents=True,exist_ok=True)
print('Deployment overrides ready; original source/configuration preserved.')
