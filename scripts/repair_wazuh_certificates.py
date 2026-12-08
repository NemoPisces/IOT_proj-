"""Add strict-verification CA KeyUsage without rotating keys or identities.

Restart the SIEM services after running. Never changes MQTT/ESP32 certificates.
"""
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

ROOT = Path(__file__).resolve().parents[1]


def main():
    directory = ROOT/'infrastructure/wazuh/local/config/wazuh_indexer_ssl_certs'
    ca = x509.load_pem_x509_certificate((directory/'root-ca.pem').read_bytes())
    key = serialization.load_pem_private_key((directory/'root-ca.key').read_bytes(), password=None)
    try:
        ca.extensions.get_extension_for_class(x509.KeyUsage)
    except x509.ExtensionNotFound:
        builder = (x509.CertificateBuilder().subject_name(ca.subject).issuer_name(ca.issuer)
            .public_key(ca.public_key()).serial_number(ca.serial_number)
            .not_valid_before(ca.not_valid_before_utc).not_valid_after(ca.not_valid_after_utc))
        for extension in ca.extensions:
            builder = builder.add_extension(extension.value, extension.critical)
        repaired = builder.add_extension(x509.KeyUsage(False, False, False, False, False,
            True, True, None, None), True).sign(key, hashes.SHA256())
        # In-place writes preserve Docker file-bind inode identity.
        for filename in ('root-ca.pem', 'root-ca-manager.pem'):
            (directory/filename).write_bytes(repaired.public_bytes(serialization.Encoding.PEM))
        print('SIEM CA repaired; keys and subject unchanged. Restart SIEM services.')
    else:
        print('SIEM CA KeyUsage already present; no changes.')


if __name__ == '__main__':
    main()
