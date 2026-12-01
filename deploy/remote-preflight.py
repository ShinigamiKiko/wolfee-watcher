#!/usr/bin/env python3
"""Read-only inventory plus reflink backups before deploying this release."""
import json
import os
from pathlib import Path
import re
import subprocess

root = Path.cwd().resolve()
if root != Path('/opt/wolfee-releases/20261128-delivery'):
    raise SystemExit('Run from the isolated delivery release directory')
backup = root / 'backups'
backup.mkdir(mode=0o700, exist_ok=True)
os.chmod(backup, 0o700)

def output(*args):
    return subprocess.check_output(args, text=True)

resources = output('kubectl', '-n', 'wolfee-watcher', 'get', 'all,cm,secret,pvc,ingress,networkpolicy,serviceaccount,role,rolebinding', '-o', 'json')
path = backup / 'namespace-before.json'
if not path.exists():
    path.write_text(resources)
    path.chmod(0o600)
hub = json.loads(output('podman', 'inspect', 'wolfee-hub_kvisior_1'))[0]
hub_summary = {'id':hub['Id'], 'image':hub['Image'], 'started':hub['State']['StartedAt']}
(backup / 'hub-before.json').write_text(json.dumps(hub_summary))
pvcs = json.loads(output('kubectl', '-n', 'wolfee-watcher', 'get', 'pvc', '-o', 'json'))['items']
for pvc in pvcs:
    name = pvc['metadata']['name']
    if not name.startswith('data-kafka-'):
        continue
    pv = json.loads(output('kubectl', 'get', 'pv', pvc['spec']['volumeName'], '-o', 'json'))
    source = Path(pv['spec']['hostPath']['path'])
    target = backup / name
    if not target.exists():
        subprocess.run(['cp', '-a', '--reflink=always', str(source), str(target)], check=True)
    print('Preserved Kafka PVC:', name)
for source in ['/root/sh/ww-dev/helm/values.yaml', '/root/work_project/sh/helm/values.yaml', '/opt/wolfee-watcher/helm/values.yaml']:
    p = Path(source)
    if p.exists():
        match = re.search(r'(?ms)^kafka:\n(.*?)(?=^[a-zA-Z]|\Z)', p.read_text())
        if match:
            print('Previous Kafka configuration:', source)
            for line in match.group(1).splitlines():
                if re.search(r'replicaCount:|replicationFactor:|minIsr:|retentionHours:|partitions:|repository:|tag:', line):
                    print(line)
print('Backup directory:', backup)
