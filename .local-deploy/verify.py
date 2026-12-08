from pathlib import Path
import json,subprocess,uuid,urllib.request,ssl
root=Path.cwd(); out={}
def run(args,**kw):
    if isinstance(kw.get('input'),str):kw['input']=kw['input'].encode()
    r=subprocess.run(['docker','--context','desktop-linux',*args],check=True,capture_output=True,**kw)
    r.stdout=r.stdout.decode();r.stderr=r.stderr.decode();return r
out['containers']=[json.loads(x) for x in run(['ps','-a','--format','{{json .}}']).stdout.splitlines()]
creds=json.loads((root/'infrastructure/wazuh/local/credentials.json').read_text())
cfg='\n'.join(['silent','show-error','fail','cacert = "/usr/share/wazuh-indexer/config/certs/root-ca.pem"','user = "admin:'+creds['admin']+'"','url = "https://wazuh.indexer:9200/_cluster/health"'])+'\n'
x=run(['exec','-i','hybrid-iot-siem-wazuh.indexer-1','curl','--config','-'],input=cfg,timeout=20)
h=json.loads(x.stdout);out['indexer']={k:h[k] for k in ['status','number_of_nodes','active_shards']}
marker=uuid.uuid4().hex
run(['exec','hybrid-iot-security-collector-1','python','-c',"from pathlib import Path;Path('/data/.deployment-persistence-check').write_text('"+marker+"')"])
run(['restart','hybrid-iot-security-collector-1'],timeout=30)
x=run(['exec','hybrid-iot-security-collector-1','python','-c',"from pathlib import Path;p=Path('/data/.deployment-persistence-check');print(p.read_text());p.unlink()"])
out['collector_persistence']=x.stdout.strip()==marker
out['dashboard_http']=urllib.request.urlopen('http://127.0.0.1:8765/physical01',timeout=10).status
out['wazuh_https']=urllib.request.urlopen('https://127.0.0.1:8443/',context=ssl._create_unverified_context(),timeout=10).status
out['models']=[m['name'] for m in json.load(urllib.request.urlopen('http://127.0.0.1:11434/api/tags',timeout=10))['models']]
(root/'.local-deploy/verification.json').write_text(json.dumps(out,indent=2))
print(json.dumps({k:v for k,v in out.items() if k!='containers'},indent=2))
