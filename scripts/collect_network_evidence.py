"""Execute the existing SOAR journal's read-only investigation playbook."""
import argparse
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from soar.engine import Engine
from soar.network_response import collect
from soar.source import query_indexer

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('incident');args=parser.parse_args()
    if not re.fullmatch('[0-9a-f]{32}',args.incident):parser.error('Invalid incident ID')
    print(collect(Engine(ROOT/'evidence/local/soar',object()),args.incident,query_indexer))
