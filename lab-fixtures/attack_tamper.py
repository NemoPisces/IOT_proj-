import sys, subprocess, uuid
from pathlib import Path
assert len(sys.argv)==3 and sys.argv[2]=='--execute', 'Usage: attack_tamper.py COM7 --execute'
port=sys.argv[1]
folder=Path(__file__).resolve().parents[1]/'evidence/local/tamper'/('attack-'+uuid.uuid4().hex)
folder.mkdir(parents=True)
def mp(*args): subprocess.run([sys.executable,'-m','mpremote','connect',port,'resume',*args],check=True)
mp('fs','cp',':/main.py',str(folder/'original-main.py'))
original=(folder/'original-main.py').read_text()
needle='            set_light(True, source="pir")'
assert original.count(needle)==1, 'Unexpected program; stop without modifying board'
changed=original.replace(needle,'            set_light(False, source="pir")')
(folder/'tampered-main.py').write_text(changed)
mp('fs','cp',str(folder/'tampered-main.py'),':/main.py')
mp('reset')
