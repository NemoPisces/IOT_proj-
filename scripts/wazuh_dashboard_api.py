"""Local Dashboard API over verified TLS. Credentials travel through stdin only."""
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=r"""
const https=require('https'),fs=require('fs');let input='';
process.stdin.on('data',x=>input+=x);process.stdin.on('end',()=>{
const a=JSON.parse(input),body=a.body===null?null:JSON.stringify(a.body);
const r=https.request({host:'127.0.0.1',port:5601,servername:'wazuh.dashboard',
ca:fs.readFileSync('/usr/share/wazuh-dashboard/certs/root-ca.pem'),method:a.method,
path:a.path,auth:'admin:'+a.password,headers:{'osd-xsrf':'true','Content-Type':'application/json'}},res=>{
let out='';res.on('data',x=>out+=x);res.on('end',()=>{let d;try{d=JSON.parse(out)}catch{d={error:'non_json_response'}};
console.log(JSON.stringify({status:res.statusCode,data:d}));});});
r.on('error',()=>{console.log(JSON.stringify({status:0,data:{error:'verified_dashboard_connection_failed'}}));process.exitCode=1});
r.setTimeout(20000,()=>r.destroy());if(body)r.write(body);r.end();});
"""


def request(method,path,body=None):
    if method not in ('GET','POST','PUT') or not path.startswith(('/api/saved_objects/','/api/status','/api/opensearch-dashboards/settings')):
        raise ValueError('dashboard_api_path_not_allowed')
    password=json.loads((ROOT/'infrastructure/wazuh/local/credentials.json').read_text())['admin']
    proc=subprocess.run(['docker','--context','desktop-linux','exec','-i','hybrid-iot-siem-wazuh.dashboard-1',
        '/usr/share/wazuh-dashboard/node/bin/node','-e',SCRIPT],input=json.dumps(
        {'method':method,'path':path,'body':body,'password':password}).encode(),capture_output=True,timeout=30)
    if proc.returncode:raise RuntimeError('verified_dashboard_api_failed')
    result=json.loads(proc.stdout)
    if result['status'] not in (200,201):raise RuntimeError('dashboard_api_http_'+str(result['status']))
    return result['data']
