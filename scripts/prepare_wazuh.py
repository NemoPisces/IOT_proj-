"""Prepare a localhost-only Wazuh lab from the pinned official template.

Secrets and generated configuration remain in the ignored local directory.
Never print rendered Compose configuration: environment includes passwords.
"""
import json
from pathlib import Path
import secrets
import shutil
import xml.etree.ElementTree as ET

import bcrypt
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from datetime import datetime, timedelta, timezone

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'infrastructure/wazuh'
LOCAL = BASE / 'local'
UP = BASE / 'upstream/single-node'


def prepare():
    if not (UP / 'docker-compose.yml').exists():
        raise SystemExit('Clone official wazuh-docker tag v4.14.9 into infrastructure/wazuh/upstream first.')
    if (LOCAL / 'compose.yml').exists():
        raise SystemExit('Local deployment already prepared; refusing to overwrite.')
    LOCAL.mkdir(parents=True, exist_ok=True)
    shutil.copytree(UP / 'config', LOCAL / 'config', dirs_exist_ok=True)
    credentials = {name: secrets.token_urlsafe(24) + 'aA1!'
                   for name in ('admin', 'kibanaserver', 'wazuh-wui')}
    (LOCAL / 'credentials.json').write_text(json.dumps(credentials, indent=2))
    users = yaml.safe_load((LOCAL / 'config/wazuh_indexer/internal_users.yml').read_text())
    users = {key: value for key, value in users.items() if key in ('_meta', 'admin', 'kibanaserver')}
    for user in ('admin', 'kibanaserver'):
        users[user]['hash'] = bcrypt.hashpw(credentials[user].encode(), bcrypt.gensalt()).decode()
    (LOCAL / 'config/wazuh_indexer/internal_users.yml').write_text(yaml.safe_dump(users))
    app_path = LOCAL / 'config/wazuh_dashboard/wazuh.yml'
    app = yaml.safe_load(app_path.read_text())
    app['hosts'][0][1513629884013]['password'] = credentials['wazuh-wui']
    app_path.write_text(yaml.safe_dump(app))

    conf_path = LOCAL / 'config/wazuh_cluster/wazuh_manager.conf'
    wrapper = ET.fromstring('<configuration>' + conf_path.read_text() + '</configuration>')
    conf = wrapper.find('ossec_config')
    # The manager reads the original producers' files, mounted read-only.
    for path in ('/iot/events.ndjson', '/sensor/eve.json', '/broker/broker.log', '/soar/audit.ndjson', '/gateway/events.ndjson'):
        entry = ET.SubElement(conf, 'localfile')
        ET.SubElement(entry, 'log_format').text = 'syslog' if path.startswith('/broker/') else 'json'
        ET.SubElement(entry, 'location').text = path
        if path == '/gateway/events.ndjson':
            ET.SubElement(entry, 'only-future-events').text = 'yes'
    # SOAR execution belongs to Phase 7. Only a future input path exists here.
    for entry in conf.findall('active-response'):
        conf.remove(entry)
    for entry in conf.findall('vulnerability-detection/enabled'):
        entry.text = 'no'
    conf_path.write_text('\n'.join(ET.tostring(child, encoding='unicode') for child in wrapper))

    compose = yaml.safe_load((UP / 'docker-compose.yml').read_text())
    compose['name'] = 'hybrid-iot-siem'
    for name, service in compose['services'].items():
        service['restart'] = 'unless-stopped'
        service['networks'] = ['siem_net']
        service.pop('links', None)
        service['logging'] = {'driver': 'local', 'options': {'max-size': '5m', 'max-file': '2'}}
        env = dict(item.split('=', 1) for item in service.get('environment', []))
        for key in ('INDEXER_URL',):
            if key in env:
                env[key] = env[key].strip('"')
        for key, user in (('INDEXER_PASSWORD', 'admin'), ('API_PASSWORD', 'wazuh-wui'),
                          ('DASHBOARD_PASSWORD', 'kibanaserver')):
            if key in env:
                env[key] = credentials[user]
        service['environment'] = env
        service['ports'] = []
    manager = compose['services']['wazuh.manager']
    manager['mem_limit'] = '2g'
    manager['volumes'] += ['collector_data:/iot:ro', 'broker_logs:/broker:ro',
        '../../../evidence/local/phase5/live:/sensor:ro',
        '../../../evidence/local/soar:/soar:ro',
        '../../../evidence/local/gateway:/gateway:ro',
        '../../../detections/wazuh/hybrid_iot_rules.xml:/var/ossec/etc/rules/hybrid_iot_rules.xml:ro']
    compose['services']['wazuh.indexer']['mem_limit'] = '3g'
    compose['services']['wazuh.dashboard']['mem_limit'] = '1536m'
    compose['services']['wazuh.dashboard']['ports'] = ['127.0.0.1:8443:5601']
    compose['networks'] = {'siem_net': {'driver': 'bridge'}}
    compose['volumes']['collector_data'] = {'external': True, 'name': 'hybrid-iot-security_collector_data'}
    compose['volumes']['broker_logs'] = {'external': True, 'name': 'hybrid-iot-security_broker_logs'}
    for folder in ('evidence/local/soar', 'evidence/local/phase5/live', 'evidence/local/gateway'):
        (ROOT / folder).mkdir(parents=True, exist_ok=True)
    (ROOT / 'evidence/local/soar/audit.ndjson').touch(exist_ok=True)

    (ROOT / 'evidence/local/gateway/events.ndjson').touch(exist_ok=True)

    # Self-signed lab CA; internal TLS verification remains enabled.
    certdir = LOCAL / 'config/wazuh_indexer_ssl_certs'
    certdir.mkdir(exist_ok=True)
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Hybrid IoT SIEM CA')])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
          .sign(ca_key, hashes.SHA256()))
    (certdir / 'root-ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (certdir / 'root-ca-manager.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (certdir / 'root-ca.key').write_bytes(ca_key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    for name in ('admin', 'wazuh.manager', 'wazuh.indexer', 'wazuh.dashboard'):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, 'US'),
            x509.NameAttribute(NameOID.LOCALITY_NAME, 'California'),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Wazuh'),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'Wazuh'),
            x509.NameAttribute(NameOID.COMMON_NAME, name)])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=180))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name), x509.DNSName('localhost')]), False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
            .sign(ca_key, hashes.SHA256()))
        (certdir / (name+'.pem')).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (certdir / (name+'-key.pem')).write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (LOCAL / 'compose.yml').write_text(yaml.safe_dump(compose, sort_keys=False))
    print('Prepared ignored local Wazuh deployment. Secrets were not printed.')


if __name__ == '__main__':
    prepare()
