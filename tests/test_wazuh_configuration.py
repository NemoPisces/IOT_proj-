"""Security preflight for generated local Wazuh configuration; no SIEM claims."""
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / 'infrastructure/wazuh/local'
pytestmark = pytest.mark.skipif(not (LOCAL/'compose.yml').exists(), reason='Local Wazuh not prepared')


def test_no_public_ports_or_default_passwords():
    config = yaml.safe_load((LOCAL/'compose.yml').read_text())
    exposed = [port for service in config['services'].values() for port in service.get('ports', [])]
    assert exposed == ['127.0.0.1:8443:5601']
    credentials = json.loads((LOCAL/'credentials.json').read_text())
    assert len(set(credentials.values())) == 3
    assert all(len(value) >= 32 for value in credentials.values())
    assert 'SecretPassword' not in (LOCAL/'compose.yml').read_text()


def test_original_log_sources_are_read_only_and_response_disabled():
    config = yaml.safe_load((LOCAL/'compose.yml').read_text())
    mounts = config['services']['wazuh.manager']['volumes']
    for target in ('/iot', '/broker', '/sensor', '/soar'):
        assert any(m.endswith(target+':ro') for m in mounts)
    conf = ET.fromstring('<root>'+(LOCAL/'config/wazuh_cluster/wazuh_manager.conf').read_text()+'</root>')
    assert not conf.findall('.//active-response')
    locations = {e.text for e in conf.findall('.//localfile/location')}
    assert {'/iot/events.ndjson', '/sensor/eve.json', '/broker/broker.log', '/soar/audit.ndjson'} <= locations


def test_certificates_match_keys_and_verified_ca():
    certs = LOCAL/'config/wazuh_indexer_ssl_certs'
    ca = x509.load_pem_x509_certificate((certs/'root-ca.pem').read_bytes())
    usage = ca.extensions.get_extension_for_class(x509.KeyUsage)
    assert usage.critical and usage.value.key_cert_sign and usage.value.crl_sign
    for name in ('admin', 'wazuh.manager', 'wazuh.indexer', 'wazuh.dashboard'):
        cert = x509.load_pem_x509_certificate((certs/(name+'.pem')).read_bytes())
        cert.verify_directly_issued_by(ca)
        key = serialization.load_pem_private_key((certs/(name+'-key.pem')).read_bytes(), password=None)
        assert key.public_key().public_numbers() == cert.public_key().public_numbers()
        assert name in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
