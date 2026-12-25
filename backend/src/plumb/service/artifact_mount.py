"""Expose only frozen import bytes to authorized application containers, read-only."""

import base64
import json
import os
from tempfile import NamedTemporaryFile


def materialize_import(store, evidence, task_id):
    manifest = next(event for event in store.list_events(task_id, kinds=('artifact_import',))
                    if event.get('kind') == 'artifact_import')
    root = store.sessions_root / '.imports' / task_id
    for item in manifest['artifacts']:
        snapshot = json.loads(evidence.read_bytes(task_id, item['evidence_id']))
        raw = (base64.b64decode(snapshot['content']) if snapshot['encoding'] == 'base64'
               else snapshot['content'].encode('utf-8'))
        path = root / item['relative_path']
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            continue
        # Publication is atomic; a killed coordinator cannot leave a half-written mounted file.
        with NamedTemporaryFile(dir=path.parent) as temporary:
            temporary.write(raw)
            temporary.flush()
            os.fsync(temporary.fileno())
            os.chmod(temporary.name, 0o444)
            os.link(temporary.name, path)
    return str(root.resolve())
