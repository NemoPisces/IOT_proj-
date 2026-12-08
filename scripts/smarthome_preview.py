"""Loopback-only UI preview. Reads the real ESP32 status; never forwards commands."""
import argparse
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import build_opener,ProxyHandler

ROOT=Path(__file__).resolve().parents[1]


def device_url(value):
    p=urlsplit(value)
    if p.scheme!='http' or p.port not in (None,80) or p.username or p.password or p.path not in ('','/') or p.query or p.fragment:
        raise ValueError('private_device_http_url_required')
    addr=ipaddress.ip_address(p.hostname)
    if not addr.is_private or addr.is_loopback:raise ValueError('private_device_address_required')
    return 'http://'+str(addr)


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass

    def send(self,status,data,mime='application/json; charset=utf-8'):
        if isinstance(data,dict):data=json.dumps(data).encode()
        if isinstance(data,str):data=data.encode('utf-8')
        self.send_response(status);self.send_header('Content-Type',mime)
        self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(data)))
        self.send_header('X-Content-Type-Options','nosniff');self.end_headers()
        try:self.wfile.write(data)
        except (BrokenPipeError,ConnectionResetError,ConnectionAbortedError):pass

    def do_GET(self):
        if self.headers.get('Host')!='127.0.0.1:'+str(self.server.server_port):
            self.send(403,{'error':'loopback_host_required'});return
        if self.path=='/':
            html=(ROOT/'deployment/ui/smarthome.html').read_text(encoding='utf-8')
            self.send(200,html.replace('<body>','<body data-preview="true">',1),'text/html; charset=utf-8')
        elif self.path=='/status':
            try:
                opener=build_opener(ProxyHandler({}))
                with opener.open(self.server.device+'/status',timeout=3) as response:
                    raw=response.read(8193)
                if len(raw)>8192:raise ValueError('status_too_large')
                status=json.loads(raw)
                if not isinstance(status,dict):raise ValueError('invalid_status')
                self.send(200,status)
            except Exception as exc:self.send(503,{'error':'real_device_unavailable','reason':type(exc).__name__})
        else:self.send(404,{'error':'not_found'})

    def do_POST(self):self.send(405,{'error':'preview_is_read_only_no_commands_forwarded'})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--device',required=True)
    p.add_argument('--port',type=int,default=8766);args=p.parse_args()
    app=ThreadingHTTPServer(('127.0.0.1',args.port),Handler);app.device=device_url(args.device)
    print('Read-only Smart Home preview: http://127.0.0.1:'+str(args.port),flush=True)
    app.serve_forever()
