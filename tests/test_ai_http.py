"""Real local HTTP transport tests, not real model inference."""
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import sys
from pathlib import Path
import threading
import time

import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ai-agent'))
from ai_agent.ollama_client import OllamaClient


@pytest.fixture
def server():
    state={'mode':'ok','requests':[]}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            state['requests'].append(self.path)
            if state['mode']=='redirect':
                self.send_response(302); self.send_header('Location','https://invalid.example'); self.end_headers(); return
            if state['mode']=='slow': time.sleep(1.3)
            data=(b'x'*140000 if state['mode']=='large' else json.dumps(
                {'models':[{'name':'test-local:tiny','digest':'a'*64}]}).encode())
            self.send_response(200); self.send_header('Content-Length',str(len(data)+(10 if state['mode']=='short' else 0))); self.end_headers()
            try: self.wfile.write(data)
            except (BrokenPipeError,ConnectionResetError,ConnectionAbortedError): pass
    service=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    service.daemon_threads=True
    thread=threading.Thread(target=lambda:service.serve_forever(poll_interval=.05),daemon=True)
    thread.start()
    yield service.server_port,state
    service.shutdown(); service.server_close(); thread.join(timeout=1)


def test_local_transport_ignores_proxy_environment_and_records_digest(server,monkeypatch):
    port,state=server
    monkeypatch.setenv('HTTP_PROXY','http://invalid.example:3128')
    client=OllamaClient('test-local:tiny',port=port)
    assert client.installed() and client.model_digest=='a'*64
    assert state['requests']==['/api/tags']


def test_redirect_never_followed(server):
    port,state=server; state['mode']='redirect'
    with pytest.raises(ValueError): OllamaClient('test-local:tiny',port=port).installed()
    assert state['requests']==['/api/tags']


def test_response_size_is_bounded(server):
    port,state=server; state['mode']='large'
    with pytest.raises(ValueError,match='too_large'): OllamaClient('test-local:tiny',port=port).installed()


def test_actual_socket_timeout(server):
    port,state=server; state['mode']='slow'
    with pytest.raises(TimeoutError): OllamaClient('test-local:tiny',port=port,timeout=1).installed()


def test_incomplete_http_body_is_not_accepted_as_success(server):
    port,state=server; state['mode']='short'
    with pytest.raises(ValueError,match='incomplete'): OllamaClient('test-local:tiny',port=port).installed()
