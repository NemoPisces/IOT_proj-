"""Create machine-local integrity signing material without replacing an existing key."""
import os
from pathlib import Path
import secrets

ROOT=Path(__file__).resolve().parents[1]


def prepare():
    directory=ROOT/'.local-deploy';directory.mkdir(exist_ok=True)
    (directory/'integrity-queue').mkdir(exist_ok=True)
    path=directory/'integrity-hmac.key'
    if not path.exists():
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(secrets.token_bytes(32))
    if not path.is_file() or len(path.read_bytes())!=32:
        raise ValueError('invalid_existing_integrity_key_manual_review_required')
    print('Host integrity queue/key ready; key not displayed or replaced.')


if __name__=='__main__':prepare()
