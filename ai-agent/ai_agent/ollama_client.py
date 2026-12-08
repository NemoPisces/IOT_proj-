"""Local-only Ollama HTTP client. No proxy, redirects, shell or cloud models."""
import http.client
import json
import re
import time

# Match preload and inference runner settings to avoid reloading on the first case.
RUNTIME_OPTIONS={'num_ctx':4096,'num_thread':4,'num_batch':128,'num_gpu':99}


class OllamaClient:
    tool_protocol='structured'

    def __init__(self, model='qwen3:4b', port=11434, timeout=180):
        if (not isinstance(model,str) or not re.fullmatch(r'[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+',model)
            or 'cloud' in model.lower()):
            raise ValueError('local_model_name_required')
        if type(port) is not int or not 1<=port<=65535 or not 1<=timeout<=180:
            raise ValueError('invalid_local_client_limits')
        self.model,self.port,self.timeout=model,port,timeout
        self.inference_calls=[]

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

    def chat(self, messages, tools, timeout=180, format_schema=None):
        started=time.monotonic()
        payload={'model':self.model,'messages':messages,
            'tools':tools,'stream':False,'think':False,'keep_alive':-1,
            'options':{'temperature':0,'seed':42,**RUNTIME_OPTIONS,'num_predict':320 if format_schema and 'summary' in format_schema.get('properties',{}) else 24}}
        if format_schema is not None: payload['format']=format_schema
        try:response=self._request('POST','/api/chat',payload,timeout)
        except Exception as exc:
            self.inference_calls.append({'stage':'assessment' if format_schema and 'summary' in format_schema.get('properties',{}) else 'tool_selection',
                'wall_seconds':round(time.monotonic()-started,3),'failed':True,'error_type':type(exc).__name__})
            raise
        self.inference_calls.append({'stage':'assessment' if format_schema and 'summary' in format_schema.get('properties',{}) else 'tool_selection',
            'wall_seconds':round(time.monotonic()-started,3),'input_characters':sum(len(m.get('content','')) for m in messages),
            **{k:response.get(k) for k in ('prompt_eval_count','eval_count','load_duration','prompt_eval_duration','eval_duration','done_reason')}})
        return response
