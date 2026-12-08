"""Synchronous NDJSON storage with bounded rotation and explicit failures."""
import json
import hashlib
import os
from pathlib import Path


class JsonlWriter:
    def __init__(self, path, max_bytes=5 * 1024 * 1024, backups=5):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.backups = backups
        self.repaired_bytes = 0
        if self.path.exists():
            with self.path.open("rb+") as stream:
                stream.seek(0, 2)
                size = stream.tell()
                # Search backwards to the last complete NDJSON record.
                pos = size
                while pos > 0:
                    start = max(0, pos - 65536)
                    stream.seek(start)
                    block = stream.read(pos - start)
                    index = block.rfind(b"\n")
                    if index >= 0:
                        pos = start + index + 1
                        break
                    pos = start
                if pos < size:
                    self.repaired_bytes = size - pos
                    stream.truncate(pos)
                    stream.flush()
                    os.fsync(stream.fileno())

    def write(self, event):
        line = (json.dumps(event, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode()
        if self.path.exists() and self.path.stat().st_size + len(line) > self.max_bytes:
            oldest = Path(str(self.path) + f".{self.backups}")
            oldest.unlink(missing_ok=True)
            for number in range(self.backups - 1, 0, -1):
                src = Path(str(self.path) + f".{number}")
                if src.exists():
                    src.replace(str(self.path) + f".{number + 1}")
            self.path.replace(str(self.path) + ".1")
        with self.path.open("ab") as stream:
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())


class BrokerTail:
    """Track offsets by file identity across rename rotation; replay is possible after crashes."""
    def __init__(self, directory, checkpoint):
        self.directory = Path(directory)
        self.checkpoint = Path(checkpoint)
        self.offsets = json.loads(self.checkpoint.read_text()) if self.checkpoint.exists() else {}
        self.anchor_path=self.checkpoint.with_suffix('.anchors.json')
        self.anchors=json.loads(self.anchor_path.read_text()) if self.anchor_path.exists() else {}

    @staticmethod
    def anchor(stream,offset):
        stream.seek(0);prefix=stream.read(min(offset,128))
        stream.seek(max(0,offset-256));tail=stream.read(min(offset,256))
        return {'offset':offset,'prefix':hashlib.sha256(prefix).hexdigest(),
            'tail':hashlib.sha256(tail).hexdigest()}

    def poll(self, consume, limit=3000):
        # Numbered backups are oldest first; mtime can tie on fast rotation.
        paths = sorted(self.directory.glob("broker.log*"),
                       key=lambda p: int(p.name.rsplit(".", 1)[1]) if p.name.rsplit(".", 1)[1].isdigit() else 0,
                       reverse=True)
        active = set()
        count = 0
        for path in paths:
            with path.open("rb") as stream:
                stat = os.fstat(stream.fileno())
                key = f"{stat.st_dev}:{stat.st_ino}"
                active.add(key)
                offset = self.offsets.get(key, 0)
                # WSL bind-mount inode/device numbers can change across a VM restart.
                # Resume only when both content anchors match the consumed prefix.
                if key not in self.offsets:
                    matches=[a['offset'] for a in self.anchors.values()
                        if 0<a['offset']<=stat.st_size and self.anchor(stream,a['offset'])==a]
                    if matches:offset=max(matches)
                if offset > stat.st_size:
                    offset = 0
                stream.seek(offset)
                while count < limit:
                    line = stream.readline(65537)
                    if not line or not line.endswith(b"\n"):
                        break
                    consume(line.decode("utf-8", "replace"), key, offset)
                    offset = stream.tell()
                    self.offsets[key] = offset
                    count += 1
                self.offsets[key]=offset
                self.anchors[key]=self.anchor(stream,offset)
        self.offsets = {k: v for k, v in self.offsets.items() if k in active}
        self.anchors = {k:v for k,v in self.anchors.items() if k in active}
        anchor_temp=self.anchor_path.with_suffix('.tmp')
        anchor_temp.write_text(json.dumps(self.anchors),encoding='utf-8')
        anchor_temp.replace(self.anchor_path)
        temp = self.checkpoint.with_suffix(".tmp")
        temp.write_text(json.dumps(self.offsets), encoding="utf-8")
        temp.replace(self.checkpoint)
