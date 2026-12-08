"""Show which AI provider is configured and, for OpenAI, which models this API key can use.

Prints configuration WITHOUT secrets. The only network call is GET /v1/models, made when
AI_PROVIDER=openai and a key is configured. Never sends incident data.
  AI_PROVIDER=openai OPENAI_API_KEY=... python scripts/ai_provider_check.py
"""
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'ai-agent'))
from ai_agent.providers import ProviderError, OpenAIProvider, provider_from_env, settings_from_env


def main():
    settings = settings_from_env(os.environ)
    report = {'settings': settings}
    try:
        provider = provider_from_env(os.environ)
    except ProviderError as exc:
        report['provider_error'] = exc.code
        print(json.dumps(report, ensure_ascii=False, indent=2)); return 1
    report['provider'] = provider.public_info()
    if isinstance(provider, OpenAIProvider):
        try:
            models = provider.list_models()
            report['models_available_to_this_key'] = models
            report['configured_model_available'] = provider.model in models
        except ProviderError as exc:
            report['list_models_error'] = exc.code
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
