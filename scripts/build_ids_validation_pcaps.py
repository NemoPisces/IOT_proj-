"""Generate labeled offline PCAP fixtures. Never opens a network socket."""
import json
from pathlib import Path
import socket
import struct

ROOT=Path(__file__).resolve().parents[1]


def checksum(raw):
    if len(raw)%2:raw+=b'\0'
    total=sum(struct.unpack('!%dH'%(len(raw)//2),raw))
    while total>>16:total=(total&65535)+(total>>16)
    return (~total)&65535


def packet(src,dst,sport,dport,seq,ack,flags,payload=b''):
    a,b=socket.inet_aton(src),socket.inet_aton(dst)
    tcp=struct.pack('!HHIIBBHHH',sport,dport,seq,ack,80,flags,8192,0,0)+payload
    check=checksum(a+b+struct.pack('!BBH',0,6,len(tcp))+tcp)
    tcp=tcp[:16]+struct.pack('!H',check)+tcp[18:]
    ip=struct.pack('!BBHHHBBH4s4s',69,0,20+len(tcp),1,0,64,6,0,a,b)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return bytes.fromhex('0200000000020200000000010800')+ip+tcp


def write(path,packets):
    with path.open('wb') as stream:
        stream.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i,raw in enumerate(packets):
            stream.write(struct.pack('<IIII',1700000000,i*10000,len(raw),len(raw))+raw)


def build(folder):
    folder.mkdir(parents=True,exist_ok=True)
    src,dst='192.0.2.10','172.18.0.4'
    for name,count in [('normal',3),('syn-burst',25)]:
        write(folder/(name+'.pcap'),[packet(src,dst,30000+i,8883,100,0,2) for i in range(count)])
    connect=b'\x10\x15\x00\x04MQTT\x04\x02\x00\x3c\x00\x09offline01'
    connack=b'\x20\x02\x00\x00'
    topic=b'lab/devices/esp32-s3-01/commands';body=struct.pack('!H',len(topic))+topic+b'offline_fixture'
    publish=bytes([0x30,len(body)])+body
    packets=[packet(src,dst,31000,1883,100,0,2),packet(dst,src,1883,31000,200,101,18),
        packet(src,dst,31000,1883,101,201,16),packet(src,dst,31000,1883,101,201,24,connect),
        packet(dst,src,1883,31000,201,101+len(connect),24,connack),
        packet(src,dst,31000,1883,101+len(connect),201+len(connack),24,publish)]
    write(folder/'plaintext-command.pcap',packets)
    (folder/'README.json').write_text(json.dumps({'kind':'synthetic_offline_test_fixture',
        'live_attack':False,'normal_expected':[], 'syn_burst_expected':[2000001],
        'plaintext_command_expected':[2000002]},indent=2))
    return folder


if __name__=='__main__':print(build(ROOT/'.local-deploy/validation/ids'))
