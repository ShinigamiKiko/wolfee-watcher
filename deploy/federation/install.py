"""Restore the k8s-test hub endpoint alongside the standalone event archive."""
import base64
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

import yaml


NS = "wolfee-watcher"
APP = "kvisior-edge"
IMAGE = "localhost/wolfee-watcher/kvisior-edge:journal-ref-v1"
LABEL = {"app.kubernetes.io/name": APP}
BACKUP = Path("/root/ww-backup/refactor-fba9c25-20261017/manifest.yaml")


def kubectl(*args):
    return subprocess.check_output(["kubectl", "-n", NS, *args], text=True)


def obj(kind, name, **fields):
    version = {"Deployment": "apps/v1", "NetworkPolicy": "networking.k8s.io/v1"}.get(kind, "v1")
    return dict(apiVersion=version, kind=kind, metadata=dict(name=name, namespace=NS, labels=LABEL), **fields)


def main():
    os.umask(0o077)
    saved = {(o["kind"], o["metadata"]["name"]): o
             for o in yaml.safe_load_all(BACKUP.read_text()) if o}
    original = saved["Deployment", "kvisior-ui"]["spec"]["template"]["spec"]["containers"][0]
    private = {e["name"]: e["value"] for e in original["env"] if "value" in e}
    data_dsn = urlsplit(private["POSTGRES_DSN"])
    if (private["KVISIOR_CLUSTER_ID"], data_dsn.hostname, data_dsn.port) != ("k8s-test", "62.109.31.6", 5433):
        raise SystemExit("The saved endpoint is not the registered k8s-test database")
    current = json.loads(kubectl("get", "deploy", "kvisior-ui", "-o", "json"))
    live = {e["name"]: e.get("value") for e in current["spec"]["template"]["spec"]["containers"][0]["env"]}
    hub = json.loads(subprocess.check_output(["podman", "inspect", "wolfee-hub_kvisior_1"]))[0]
    hub_env = dict(e.split("=", 1) for e in hub["Config"]["Env"] if "=" in e)
    if hub_env["KVISIOR_MODE"] != "hub" or not hub_env["KVISIOR_FEDERATION_TOKEN"]:
        raise SystemExit("No active federation identity")
    secret = obj("Secret", APP, type="Opaque", stringData={
        "POSTGRES_DSN": private["POSTGRES_DSN"],
        "POSTGRES_CONTROL_DSN": private["POSTGRES_CONTROL_DSN"],
        "KVISIOR_FEDERATION_TOKEN": hub_env["KVISIOR_FEDERATION_TOKEN"],
        "KVISIOR_SOURCE_JOURNAL_DSN": live["POSTGRES_DSN"],
        "INTERNAL_PUSH_SECRET": live["INTERNAL_PUSH_SECRET"],
    })
    ca = json.loads(kubectl("get", "secret", "wolfee-watcher-ca", "-o", "json"))["data"]["ca.crt"]
    certs = obj("ConfigMap", APP + "-ca", data={
        "internal.crt": base64.b64decode(ca).decode(),
        "ca.crt": saved["ConfigMap", "postgres-ca"]["data"]["ca.crt"],
    })
    values = {
        "KVISIOR_CLUSTER_ID": "k8s-test", "KVISIOR_MODE": "edge",
        "KVISIOR_ADVERTISE_URL": private["KVISIOR_ADVERTISE_URL"],
        "CERT_SERVER_ADDR": "https://cert-server.wolfee-watcher.svc.cluster.local:8092", "MTLS_REQUIRED": "true",
        "MTLS_CA_FILE": "/etc/wolfee-watcher/pg-ca/internal.crt", "POD_NAMESPACE": NS,
        "KVISIOR_ADDR": ":8080", "KVISIOR_TLS_ADDR": ":8443",
        "KVISIOR_TLS_CERT_FILE": "/tls/tls.crt", "KVISIOR_TLS_KEY_FILE": "/tls/tls.key",
        "KVISIOR_SECURE_COOKIE": "true",
    }
    volume_mounts = [{"name": k, "mountPath": p, "readOnly": True}
                     for k, p in [("tls", "/tls"), ("ca", "/etc/wolfee-watcher/pg-ca")]]
    container = dict(name="edge", image=IMAGE, imagePullPolicy="Never",
                     env=[dict(name=k, value=v) for k, v in values.items()],
                     envFrom=[{"secretRef": {"name": APP}}], volumeMounts=volume_mounts,
                     ports=[dict(name="federation", containerPort=8443)],
                     readinessProbe={"httpGet": {"path": "/health", "port": 8080}, "periodSeconds": 5},
                     resources={"requests": {"cpu": "50m", "memory": "64Mi"},
                                "limits": {"cpu": "1", "memory": "384Mi"}},
                     securityContext={"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                      "capabilities": {"drop": ["ALL"]}})
    pod = dict(serviceAccountName="kvisior", containers=[container],
               securityContext={"runAsNonRoot": True, "runAsUser": 65534},
               volumes=[{"name": "tls", "secret": {"secretName": "kvisior-federation-tls"}},
                        {"name": "ca", "configMap": {"name": APP + "-ca"}}])
    deploy = obj("Deployment", APP, spec=dict(replicas=1, selector={"matchLabels": LABEL},
                 template={"metadata": {"labels": LABEL}, "spec": pod}))
    svc = obj("Service", APP, spec=dict(type="NodePort", externalTrafficPolicy="Local", selector=LABEL,
              ports=[dict(name="federation", port=8443, targetPort=8443, nodePort=30443)]))
    net = obj("NetworkPolicy", APP, spec={"podSelector": {"matchLabels": LABEL}, "policyTypes": ["Ingress"],
              "ingress": [{"from": [{"ipBlock": {"cidr": "62.109.31.6/32"}}],
                           "ports": [{"port": 8443, "protocol": "TCP"}]}]})
    manifest = json.dumps(dict(apiVersion="v1", kind="List", items=[secret, certs, net, deploy, svc]))
    for flags in [["--dry-run=server"], []]:
        subprocess.run(["kubectl", "-n", NS, "apply", "--server-side", "--field-manager=wolfee-edge",
                        *flags, "-f", "-"], input=manifest, text=True, check=True)


if __name__ == "__main__":
    main()
