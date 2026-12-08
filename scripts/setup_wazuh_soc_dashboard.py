"""Create an owned SOC dashboard with live queries; preserve existing objects."""
from datetime import datetime,timezone
import json
from pathlib import Path
from wazuh_dashboard_api import request,ROOT

PREFIX='hybrid-iot-'
INDEX='wazuh-alerts-*'


def search_source(query):
    return {'query':{'language':'lucene','query':query},'filter':[],
            'indexRefName':'kibanaSavedObjectMeta.searchSourceJSON.index'}


def build_objects():
    objects=[]
    reference={'name':'kibanaSavedObjectMeta.searchSourceJSON.index','type':'index-pattern','id':INDEX}
    def visualization(id,title,type,query='',aggs=None,params=None):
        object={'type':'visualization','id':PREFIX+id,'attributes':{'title':title,
            'visState':json.dumps({'title':title,'type':type,'params':params or {},'aggs':aggs or []},ensure_ascii=False),
            'uiStateJSON':'{}','description':'Live Wazuh evidence. Alert counts are not unique attack counts.',
            'kibanaSavedObjectMeta':{'searchSourceJSON':json.dumps(search_source(query))}},'references':[reference]}
        objects.append(object);return object['id']
    def count(id,title,query):
        return visualization(id,title,'metric',query,[{'id':'1','enabled':True,'type':'count','schema':'metric','params':{'customLabel':'alert'}}],
            {'addTooltip':True,'addLegend':False,'type':'metric','metric':{'percentageMode':False,'useRanges':False,'colorSchema':'Green to Red','metricColorMode':'None','style':{'bgFill':'#000','bgColor':False,'labelColor':False,'subText':'','fontSize':36},'colorsRange':[{'from':0,'to':100000}],'invertColors':False,'labels':{'show':True}}})
    intro=visualization('guide','Cách đọc dashboard · Phạm vi bằng chứng','markdown',params={'markdown':
        '# HYBRID IoT · Security Operations\n'
        '**Phát hiện → phân tích → quyết định → phản hồi → xác minh**\n\n'
        'SC01: MQTT trái quyền · SC02: replay · SC03: đèn PIR. '
        '**Số alert không phải số cuộc tấn công duy nhất.** Telemetry, audit, marker và khôi phục được tách riêng.\n\n'
        '[Agent & SOAR](http://127.0.0.1:8765/defender) · '
        '[Luồng cảnh báo bảo mật](/app/discover#/view/hybrid-iot-findings) · '
        '[Nhật ký SOAR](/app/discover#/view/hybrid-iot-soar-journal)\n\n'
        'Suricata là IDS thụ động, không giải mã MQTT TLS. Broker/Gateway chặn; Wazuh phát hiện và lưu bằng chứng. '
        'AI đề xuất không đồng nghĩa đã thực thi. Đèn thật cần quan sát của người vận hành.','fontSize':12,'openLinksInNewTab':False})
    metrics=[count('metric-acl','SC01 · Alert MQTT bị ACL từ chối','rule.id:110101'),
        count('metric-replay','SC02 · Alert replay bị Gateway chặn','rule.id:110190'),
        count('metric-light','SC03 · Alert chính sách đèn PIR','rule.id:110200'),
        count('metric-ids','IDS · Alert đạt ngưỡng SYN','rule.id:110170'),
        count('metric-recovery','SOAR · Xác minh khôi phục AUTO','data.source:soar AND data.event_type:light_auto_restored_verified'),
        count('metric-errors','SOAR · Bản ghi thực thi lỗi','data.source:soar AND data.event_type:(action_failed OR light_recovery_failed OR evidence_collection_failed OR network_collection_failed)')]
    trend=visualization('security-trend','Cảnh báo 3 kịch bản theo thời gian','histogram',
        'rule.id:(110101 OR 110190 OR 110200)',[
            {'id':'1','enabled':True,'type':'count','schema':'metric','params':{'customLabel':'Số alert'}},
            {'id':'2','enabled':True,'type':'date_histogram','schema':'segment','params':{'field':'timestamp','interval':'auto','min_doc_count':0}},
            {'id':'3','enabled':True,'type':'terms','schema':'group','params':{'field':'rule.id','size':3,'order':'desc','orderBy':'1'}}],
        {'addTooltip':True,'addLegend':True,'legendPosition':'bottom','mode':'stacked','type':'histogram'})
    rules=visualization('security-rules','Phân bố alert theo rule · không gồm telemetry/audit','table',
        'rule.id:(110101 OR 110190 OR 110200 OR 110170)',[
            {'id':'1','enabled':True,'type':'count','schema':'metric','params':{'customLabel':'Số alert'}},
            {'id':'2','enabled':True,'type':'terms','schema':'bucket','params':{'field':'rule.id','size':10,'order':'desc','orderBy':'1','customLabel':'Rule ID'}}],
        {'perPage':10,'showPartialRows':False,'showMetricsAtAllLevels':False,'showTotal':True,'totalFunc':'sum'})
    def search(id,title,query,columns):
        obj={'id':PREFIX+id,'type':'search','attributes':{'title':title,'description':'Real indexed documents; newest first.',
            'columns':columns,'sort':[['timestamp','desc']],'kibanaSavedObjectMeta':{'searchSourceJSON':json.dumps(search_source(query))}},'references':[reference]}
        objects.append(obj);return obj['id']
    findings=search('findings','01 · Cảnh báo bảo mật: SC01 / SC02 / SC03','rule.id:(110101 OR 110190 OR 110200)',
        ['timestamp','rule.id','rule.description','data.payload.actor_id','data.correlation_id','location'])
    journal=search('soar-journal','02 · SOAR: quyết định / thực thi / xác minh — không phải số tấn công','data.source:soar',
        ['timestamp','data.event_type','data.payload.approval_basis','data.payload.action','data.correlation_id','rule.description'])
    device=search('device-state','03 · ESP32: telemetry vận hành và trạng thái phần cứng',
        'data.source:device AND data.device_id:"esp32-s3-01" AND data.event_type:(health OR state OR motion_detected OR motion_cleared OR light_control OR fan_control)',
        ['timestamp','data.event_type','data.payload.light_mode','data.payload.motion','data.payload.light','data.payload.sensor'])
    ids=search('ids-context','04 · IDS: quan sát mạng — chưa chứng minh chặn hay DoS','rule.id:(110170 OR 110171)',
        ['timestamp','rule.description','data.alert.signature_id','data.src_ip','data.dest_ip','data.dest_port','data.alert.action'])
    panels=[];refs=[]
    def panel(id,type,x,y,w,h):
        n=str(len(panels)+1);name='panel_'+n
        refs.append({'name':name,'type':type,'id':id})
        panels.append({'panelIndex':n,'type':type,'panelRefName':name,'embeddableConfig':{},
            'gridData':{'x':x,'y':y,'w':w,'h':h,'i':n},'version':'7.10.2'})
    panel(intro,'visualization',0,0,48,8)
    for i,id in enumerate(metrics):panel(id,'visualization',(i%3)*16,8+(i//3)*7,16,7)
    panel(trend,'visualization',0,22,32,13);panel(rules,'visualization',32,22,16,13)
    for i,id in enumerate([findings,journal,device,ids]):panel(id,'search',0,35+i*15,48,15)
    objects.append({'id':'hybrid-iot-soc-v1','type':'dashboard','attributes':{
        'title':'HYBRID IoT · SOC — Phát hiện, phản hồi & xác minh',
        'description':'SC01 ACL / SC02 replay / SC03 PIR light. Live data; operations and audit separated from security findings.',
        'panelsJSON':json.dumps(panels),'optionsJSON':json.dumps({'useMargins':True,'hidePanelTitles':False}),
        'version':1,'timeRestore':True,'timeFrom':'now-24h','timeTo':'now',
        'refreshInterval':{'pause':False,'value':30000},
        'kibanaSavedObjectMeta':{'searchSourceJSON':json.dumps({'query':{'language':'lucene','query':''},'filter':[]})}},'references':refs})
    return objects


def main():
    folder=ROOT/'.local-deploy/validation/wazuh-ui';folder.mkdir(parents=True,exist_ok=True)
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    previous=request('GET','/api/saved_objects/_find?type=dashboard&type=visualization&type=search&per_page=1000')
    # Backup all objects we own before an idempotent update. Stock objects are untouched.
    owned=[o for o in previous.get('saved_objects',[]) if o['id'].startswith(PREFIX)]
    (folder/(stamp+'-owned-objects-before.json')).write_text(json.dumps(owned,indent=2))
    objects=build_objects()
    for o in objects:
        result=request('POST','/api/saved_objects/'+o['type']+'/'+o['id']+'?overwrite=true',
            {'attributes':o['attributes'],'references':o['references']})
        if result.get('id')!=o['id']:raise ValueError('dashboard_object_id_mismatch')
    (folder/'soc-saved-objects.ndjson').write_text('\n'.join(json.dumps(o,ensure_ascii=False) for o in objects)+'\n',encoding='utf-8')
    settings=request('GET','/api/opensearch-dashboards/settings')
    (folder/(stamp+'-settings-before.json')).write_text(json.dumps(settings,indent=2))
    request('POST','/api/opensearch-dashboards/settings',{'changes':{'dateFormat:tz':'Asia/Ho_Chi_Minh',
        'timepicker:timeDefaults':json.dumps({'from':'now-24h','to':'now'}),
        'timepicker:refreshIntervalDefaults':json.dumps({'pause':False,'value':30000})}})
    verified=request('GET','/api/saved_objects/dashboard/hybrid-iot-soc-v1')
    print(json.dumps({'created_objects':len(objects),'dashboard':verified['attributes']['title'],
        'url':'https://127.0.0.1:8443/app/dashboards#/view/hybrid-iot-soc-v1',
        'tls_verification':True,'timezone':'Asia/Ho_Chi_Minh','window':'last_24_hours','refresh_seconds':30},ensure_ascii=True))


if __name__=='__main__':main()
