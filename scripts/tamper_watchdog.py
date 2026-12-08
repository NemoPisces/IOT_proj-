"""Restore application after a bounded demo if the main workflow is interrupted."""
import argparse
import json
import time
from pathlib import Path
from check_device_integrity import recover


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--run',type=Path,required=True);a=p.parse_args()
    deadline=time.monotonic()+600
    while time.monotonic()<deadline:
        if (a.run/'scenario-complete.json').exists() or (a.run/'application-restored.json').exists():raise SystemExit(0)
        time.sleep(2)
    try:
        result=recover(a.run)
        (a.run/'watchdog-recovery.json').write_text(json.dumps(result,indent=2))
        # Never silently undo a SOAR ACL quarantine after an interrupted workflow.
    except Exception as exc:
        (a.run/'watchdog-recovery.json').write_text(json.dumps({'error':type(exc).__name__,
            'manual_usb_recovery_required':True,'acl_unchanged':True}))
