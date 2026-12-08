"""Convenience CLI over the shared, verified Wazuh reader; no separate credentials logic."""
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from soar.source import query_indexer

def search(query):
    return query_indexer({'size':100,'query':query,'sort':[{'timestamp':'asc'}]})['hits']['hits']

def event(event_id):return search({'term':{'data.event_id':event_id}})

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('event_id');a=p.parse_args()
    print(json.dumps([{'rule':v['_source']['rule']['id'],'document':v['_id'],
        'location':v['_source']['location']} for v in event(a.event_id)]))
