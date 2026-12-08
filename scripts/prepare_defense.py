"""Idempotently add the genuine gateway log source; preserve existing config/data."""
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


def prepare(root=ROOT):
    folder = root/'evidence/local/gateway'
    folder.mkdir(parents=True, exist_ok=True)
    (folder/'events.ndjson').touch(exist_ok=True)
    path = root/'infrastructure/wazuh/local/config/wazuh_cluster/wazuh_manager.conf'
    original = path.read_text(encoding='utf-8')
    wrapper = ET.fromstring('<configuration>'+original+'</configuration>')
    conf = wrapper.find('ossec_config')
    if conf is None: raise ValueError('missing_ossec_config')
    gateway_entry = next((e for e in conf.findall('localfile')
                          if e.findtext('location') == '/gateway/events.ndjson'), None)
    changed = False
    if gateway_entry is None:
        backup = root/'.local-deploy/defense-config-backup'
        backup.mkdir(parents=True, exist_ok=True)
        target = backup/'wazuh_manager.before-gateway.conf'
        if not target.exists(): shutil.copy2(path, target)
        gateway_entry = ET.SubElement(conf, 'localfile')
        ET.SubElement(gateway_entry, 'log_format').text = 'json'
        ET.SubElement(gateway_entry, 'location').text = '/gateway/events.ndjson'
        changed = True
    if gateway_entry.findtext('only-future-events') != 'yes':
        backup = root/'.local-deploy/defense-config-backup'
        backup.mkdir(parents=True, exist_ok=True)
        target = backup/'wazuh_manager.before-gateway.conf'
        if not target.exists(): shutil.copy2(path, target)
        option = gateway_entry.find('only-future-events')
        if option is None:
            option = ET.SubElement(gateway_entry, 'only-future-events')
        option.text = 'yes'
        changed = True
    if changed:
        path.write_text('\n'.join(ET.tostring(c, encoding='unicode') for c in wrapper), encoding='utf-8')
    return folder


if __name__ == '__main__':
    print('Gateway audit source prepared: '+str(prepare()))
