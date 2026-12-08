"""Start the loopback-only SC01 presentation dashboard. No simulation on startup."""
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scenario-runner'))
from demo.server import serve

ALLOWED=('AI_','OPENAI_MODEL','OPENAI_BASE_URL','OPENAI_REASONING_EFFORT','OPENAI_STORE','OLLAMA_MODEL')


def load_ai_settings(path=ROOT/'.local-deploy/ai-provider.env'):
    """Non-secret AI settings only. The API key is never read from here."""
    if not path.exists():return
    for line in path.read_text(encoding='utf-8').splitlines():
        line=line.strip()
        if not line or line.startswith('#') or '=' not in line:continue
        name,value=line.split('=',1)
        name=name.strip()
        if name.startswith(ALLOWED) and name not in os.environ and name!='OPENAI_API_KEY':
            os.environ[name]=value.strip()


if __name__=='__main__':
    load_ai_settings()
    serve()
