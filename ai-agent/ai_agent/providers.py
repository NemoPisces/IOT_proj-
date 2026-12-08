"""LLM provider abstraction: local Ollama (default) or OpenAI Responses API (opt-in).

Rules enforced here:
- The provider only turns a prompt into JSON text. It never calls tools, MQTT or SOAR.
- The OpenAI key is read on the backend from the environment or a secret file; it is never
  logged, returned in errors, or exposed to the frontend.
- Every call has a hard timeout, an output-token cap and a daily token ledger.
- No model name is hardcoded for OpenAI: it must be configured, and `list_models()` shows
  what the account can actually use.
"""
from datetime import datetime, timezone
import http.client
import json
from pathlib import Path
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
USAGE_FILE = ROOT / 'evidence/local/ai/usage.json'
DEFAULT_KEY_FILE = ROOT / 'infrastructure/secrets/openai_api_key'


class ProviderError(Exception):
    """Safe error: `code` is a short slug, never contains secrets or response bodies."""

    def __init__(self, code, status=None):
        super().__init__(code)
        self.code, self.status = code, status


class ProviderResult:
    def __init__(self, text, provider, model, latency_ms, usage, meta=None):
        self.text, self.provider, self.model = text, provider, model
        self.latency_ms, self.usage, self.meta = latency_ms, usage or {}, meta or {}


def _int_env(env, name, default, low, high):
    try:
        value = int(env.get(name, default))
    except (TypeError, ValueError):
        return default
    return max(low, min(high, value))


class Provider:
    name = 'base'
    model = ''

    def generate(self, system, user, schema, max_output_tokens, timeout):  # pragma: no cover
        raise NotImplementedError

    def public_info(self):
        return {'provider': self.name, 'model': self.model}


class OllamaProvider(Provider):
    name = 'ollama'

    def __init__(self, model='qwen3:4b', port=11434):
        from .ollama_client import OllamaClient
        self.client = OllamaClient(model, port=port)
        self.model = model

    def generate(self, system, user, schema, max_output_tokens, timeout):
        from .ollama_client import RUNTIME_OPTIONS
        started = time.monotonic()
        payload = {'model': self.model, 'stream': False, 'think': False, 'keep_alive': -1,
                   'messages': [{'role': 'system', 'content': system}, {'role': 'user', 'content': user}],
                   'format': schema,
                   'options': {'temperature': 0, 'seed': 42, **RUNTIME_OPTIONS,
                               'num_predict': max_output_tokens}}
        try:
            if not self.client.installed():
                raise ProviderError('local_model_not_installed')
            response = self.client._request('POST', '/api/chat', payload, timeout)
        except ProviderError:
            raise
        except (OSError, TimeoutError, http.client.HTTPException):
            raise ProviderError('local_model_unavailable_or_timeout')
        except ValueError as exc:
            raise ProviderError(str(exc) if str(exc).startswith(('model_', 'local_')) else 'local_model_error')
        message = response.get('message')
        if not isinstance(message, dict) or not isinstance(message.get('content'), str):
            raise ProviderError('model_message_invalid')
        usage = {'input_tokens': response.get('prompt_eval_count'), 'output_tokens': response.get('eval_count')}
        meta = {k: response.get(k) for k in ('load_duration', 'prompt_eval_duration', 'eval_duration', 'done_reason')}
        return ProviderResult(message['content'], self.name, self.model,
                              round((time.monotonic() - started) * 1000), usage, meta)


class OpenAIProvider(Provider):
    """OpenAI Responses API (POST /v1/responses) with Structured Outputs."""
    name = 'openai'

    def __init__(self, model, api_key, base_url='https://api.openai.com/v1', reasoning_effort=None, store=False):
        if not model:
            raise ProviderError('openai_model_not_configured')
        if not api_key:
            raise ProviderError('openai_api_key_not_configured')
        parsed = urllib.parse.urlsplit(base_url)
        local = parsed.hostname in ('127.0.0.1', 'localhost', '::1')
        if parsed.scheme != 'https' and not (parsed.scheme == 'http' and local):
            raise ProviderError('openai_base_url_must_be_https')
        self.model, self._key, self.base_url = model, api_key, base_url.rstrip('/')
        self.reasoning_effort, self.store = reasoning_effort, store

    def _call(self, method, path, body, timeout):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.base_url + path, data=data, method=method, headers={
            'Authorization': 'Bearer ' + self._key, 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(1_000_000)
            return json.loads(raw)
        except urllib.error.HTTPError as exc:
            code = 'openai_http_' + str(exc.code)
            try:
                detail = json.loads(exc.read(20000)).get('error', {})
                kind = detail.get('code') or detail.get('type')
                if isinstance(kind, str) and kind.replace('_', '').isalnum() and len(kind) <= 60:
                    code += ':' + kind
            except (ValueError, OSError, AttributeError):
                pass
            raise ProviderError(code, exc.code)
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
            raise ProviderError('openai_unreachable_or_timeout')
        except ValueError:
            raise ProviderError('openai_response_not_json')

    def list_models(self, timeout=10):
        """Model ids this API key can actually use (GET /v1/models)."""
        data = self._call('GET', '/models', None, timeout).get('data', [])
        return sorted(m['id'] for m in data if isinstance(m, dict) and isinstance(m.get('id'), str))

    def generate(self, system, user, schema, max_output_tokens, timeout):
        started = time.monotonic()
        body = {'model': self.model, 'instructions': system, 'input': user,
                'max_output_tokens': max_output_tokens, 'store': self.store,
                'text': {'format': {'type': 'json_schema', 'name': 'soc_incident_analysis',
                                    'strict': True, 'schema': schema}}}
        if self.reasoning_effort:
            body['reasoning'] = {'effort': self.reasoning_effort}
        response = self._call('POST', '/responses', body, timeout)
        if response.get('status') not in (None, 'completed'):
            raise ProviderError('openai_response_' + str(response.get('status'))[:30])
        text = None
        for item in response.get('output') or []:
            if isinstance(item, dict) and item.get('type') == 'message':
                for part in item.get('content') or []:
                    if isinstance(part, dict) and part.get('type') == 'refusal':
                        raise ProviderError('openai_refusal')
                    if isinstance(part, dict) and part.get('type') == 'output_text':
                        text = part.get('text')
        if not isinstance(text, str):
            raise ProviderError('openai_no_output_text')
        usage = response.get('usage') or {}
        return ProviderResult(text, self.name, str(response.get('model') or self.model),
                              round((time.monotonic() - started) * 1000),
                              {'input_tokens': usage.get('input_tokens'), 'output_tokens': usage.get('output_tokens')},
                              {'response_id': response.get('id')})

    def public_info(self):
        return {'provider': self.name, 'model': self.model, 'base_url_host': urllib.parse.urlsplit(self.base_url).hostname,
                'store': self.store}


def _read_key(env):
    key = env.get('OPENAI_API_KEY', '').strip()
    if key:
        return key
    path = Path(env.get('OPENAI_API_KEY_FILE') or DEFAULT_KEY_FILE)
    try:
        return path.read_text(encoding='utf-8').strip()
    except OSError:
        return ''


def provider_from_env(env=None):
    """Select a provider from configuration. Default is the local Ollama model."""
    env = {} if env is None else env  # the caller passes os.environ; this package never imports os
    name = (env.get('AI_PROVIDER') or 'ollama').strip().lower()
    if name == 'ollama':
        return OllamaProvider(env.get('OLLAMA_MODEL') or 'qwen3:4b')
    if name == 'openai':
        return OpenAIProvider(env.get('OPENAI_MODEL', '').strip(), _read_key(env),
                              env.get('OPENAI_BASE_URL') or 'https://api.openai.com/v1',
                              env.get('OPENAI_REASONING_EFFORT') or None,
                              store=env.get('OPENAI_STORE', '').lower() in ('1', 'true', 'yes'))
    raise ProviderError('unknown_ai_provider')


def settings_from_env(env=None):
    env = {} if env is None else env
    cloud = (env.get('AI_PROVIDER') or 'ollama').strip().lower() == 'openai'
    return {'timeout_seconds': _int_env(env, 'AI_TIMEOUT_SECONDS', 20 if cloud else 60, 3, 120),
            'max_output_tokens': _int_env(env, 'AI_MAX_OUTPUT_TOKENS', 900, 200, 4000),
            'daily_token_limit': _int_env(env, 'AI_DAILY_TOKEN_LIMIT', 200000 if cloud else 0, 0, 50_000_000),
            'fallback_to_local': env.get('AI_FALLBACK_TO_LOCAL', '').lower() in ('1', 'true', 'yes'),
            'analysis_mode': (env.get('AI_ANALYSIS_MODE') or 'fast').strip().lower(),
            'report_detail': (env.get('AI_REPORT_DETAIL') or 'auto').strip().lower()}


# ---- daily token ledger (cost guard) -------------------------------------------------

def _today():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d')


def tokens_used_today(path=None):
    path = Path(path or USAGE_FILE)
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        return int(data.get('tokens', 0)) if data.get('date') == _today() else 0
    except (OSError, ValueError, TypeError):
        return 0


def check_budget(limit, path=None):
    if limit and tokens_used_today(path) >= limit:
        raise ProviderError('daily_token_limit_reached')


def record_usage(result, path=None):
    path = Path(path or USAGE_FILE)
    total = sum(v for v in (result.usage.get('input_tokens'), result.usage.get('output_tokens')) if isinstance(v, int))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({'date': _today(), 'tokens': tokens_used_today(path) + total}), encoding='utf-8')
    except OSError:
        pass
