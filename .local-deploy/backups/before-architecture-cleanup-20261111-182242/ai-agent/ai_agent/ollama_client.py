"""Local-only Ollama HTTP client. No proxy, redirects, shell or cloud models."""
import http.client
import json
import re
import time


class OllamaClient:
    tool_protocol='structured'

    def __init__(self, model='qwen3:1.7b', port=11434, timeout=120):
        if (not isinstance(model,str) or not re.fullmatch(r'[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+',model)
            or 'cloud' in model.lower()):
            raise ValueError('local_model_name_required')
        if type(port) is not int or not 1<=port<=65535 or not 1<=timeout<=120:
            raise ValueError('invalid_local_client_limits')
        self.model,self.port,self.timeout=model,port,timeout

    def _request(self, method, path, data=None, timeout=None):
        body = json.dumps(data,allow_nan=False).encode() if data is not None else None
        if body is not None and len(body)>131072: raise ValueError('model_request_too_large')
        limit = min(self.timeout, timeout or self.timeout)
        deadline = time.monotonic()+limit
        conn = http.client.HTTPConnection('127.0.0.1',self.port,timeout=limit)
        try:
            conn.connect()
            transport=conn.sock
            remaining=deadline-time.monotonic()
            if remaining<=0: raise TimeoutError('local_model_deadline')
            transport.settimeout(remaining)
            conn.request(method,path,body=body,headers={'Content-Type':'application/json'})
            remaining=deadline-time.monotonic()
            if remaining<=0: raise TimeoutError('local_model_deadline')
            transport.settimeout(remaining)
            response = conn.getresponse()
            if response.status != 200: raise ValueError('local_model_http_error')
            declared=response.getheader('Content-Length')
            expected=int(declared) if declared is not None else None
            if expected is not None and not 0<=expected<=131072:
                raise ValueError('model_response_too_large')
            content = bytearray()
            while True:
                # HTTPResponse closes its socket when Content-Length is consumed.
                # Do not reconfigure a closed WinSock handle on the next pass.
                if response.isclosed(): break
                remaining = deadline-time.monotonic()
                if remaining<=0: raise TimeoutError('local_model_deadline')
                transport.settimeout(remaining)
                part = response.read1(4096)
                if not part: break
                content.extend(part)
                if len(content)>131072: raise ValueError('model_response_too_large')
            if expected is not None and len(content)!=expected:
                raise ValueError('incomplete_model_response')
            return json.loads(content)
        finally:
            conn.close()

    def installed(self):
        models = self._request('GET','/api/tags',timeout=5).get('models',[])
        for model in models:
            if isinstance(model,dict) and model.get('name')==self.model:
                value=model.get('digest','')
                self.model_digest=value if isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) else None
                return True
        return False

    def chat(self, messages, tools, timeout=120, format_schema=None):
        payload={'model':self.model,'messages':messages,
            'tools':tools,'stream':False,'think':False,'keep_alive':'2m',
            'options':{'temperature':0,'seed':42,'num_ctx':4096,'num_predict':384 if format_schema is not None else 64}}
        if format_schema is not None: payload['format']=format_schema
        return self._request('POST','/api/chat',payload,timeout)
