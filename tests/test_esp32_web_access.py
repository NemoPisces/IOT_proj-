"""Exercise the actual HTTP handler with fake streams and no hardware imports."""
import ast
import asyncio
from pathlib import Path
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[1]


def request(peer,path,method='GET'):
    source=ast.parse((ROOT/'esp32/main.py').read_text(encoding='utf-8'))
    functions=[node for node in source.body if isinstance(node,ast.AsyncFunctionDef)
               and node.name in ('read_headers','http_client')]
    calls=[]
    namespace={'asyncio':asyncio,'config':SimpleNamespace(WEB_ALLOWED_CLIENTS=['10.33.162.2']),
        'HTML':'page','snapshot':lambda:{'fans':[False,False]},'json':__import__('json'),
        'set_fan':lambda *args:calls.append(args)}
    exec(compile(ast.Module(body=functions,type_ignores=[]),'main.py','exec'),namespace)
    class Reader:
        async def read(self,n):return (method+' '+path+' HTTP/1.1\r\nHost: board\r\n\r\n').encode()
    class Writer:
        content=b''
        def get_extra_info(self,key):return (peer,12345)
        def write(self,data):self.content+=data
        async def drain(self):pass
        def close(self):pass
        async def wait_closed(self):pass
    writer=Writer();asyncio.run(namespace['http_client'](Reader(),writer))
    return writer.content,calls


def test_allowed_laptop_reads_status_without_token():
    content,calls=request('10.33.162.2','/status')
    assert b'200 OK' in content and b'fans' in content and not calls


def test_other_ip_cannot_control_fans():
    content,calls=request('10.33.162.99','/fan/1/on','POST')
    assert b'403 Forbidden' in content and not calls


def test_allowed_laptop_control_no_longer_requires_token():
    content,calls=request('10.33.162.2','/fan/1/off','POST')
    assert b'200 OK' in content and calls==[(0,False,'web')]


def test_dashboard_does_not_request_or_store_token():
    source=ast.parse((ROOT/'esp32/web_ui.py').read_text(encoding='utf-8'))
    html=ast.literal_eval(next(node.value for node in source.body if isinstance(node,ast.Assign)))
    assert 'iotControlToken' not in html and 'Local control token' not in html
