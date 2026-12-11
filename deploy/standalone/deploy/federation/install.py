"""Restore the SQL-free federation proxy for the existing k8s-test hub."""
import json
import os
import subprocess


NS = "wolfee-watcher"
APP = "kvisior-edge"
IMAGE = os.environ.get("WOLFEE_FEDERATION_IMAGE", "localhost/wolfee-watcher/kvisior-hub:journal-v1")
LABEL = {"app.kubernetes.io/name": APP}


def kubectl(*args):
    return subprocess.check_output(["kubectl", "-n", NS, *args], text=True)


def obj(kind, name, **fields):
    version = {"Deployment": "apps/v1", "NetworkPolicy": "networking.k8s.io/v1"}.get(kind, "v1")
    return dict(apiVersion=version, kind=kind, metadata=dict(name=name, namespace=NS, labels=LABEL), **fields)


def main():
    os.umask(0o077)
    # PKI, per-cluster credentials and the TokenReview service account are provisioned separately.
    for secret in [APP, "kvisior-federated-audit", "wolfee-watcher-audit-reader", "kvisior-federation-tls"]:
        kubectl("get", "secret", secret, "-o", "name")
    kubectl("get", "configmap", APP + "-ca", "-o", "name")
    existing = json.loads(kubectl("get", "deployment", APP, "--ignore-not-found", "-o", "json") or "{}")
    containers = existing.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
    retained = [e for c in containers if c["name"] == "edge" for e in c.get("env", [])
                if e["name"].startswith("KVISIOR_TERMINAL_") or e["name"] == "BLOCK_POLICY_ALERT_NAMES"]
    refs = {"INTERNAL_PUSH_SECRET": (APP, "INTERNAL_PUSH_SECRET"),
            "KVISIOR_FEDERATION_TOKEN": (APP, "KVISIOR_FEDERATION_TOKEN"),
            "KVISIOR_AUDIT_EDGE_KEY": ("kvisior-federated-audit", "key"),
            "AUDIT_READER_SECRET": ("wolfee-watcher-audit-reader", "token")}
    values = {
        "KVISIOR_CLUSTER_ID": "k8s-test", "KVISIOR_MODE": "federated-proxy",
        "KVISIOR_HUB_URL": "https://62.109.31.6:8443", "KVISIOR_HUB_CA": "/etc/wolfee-watcher/pg-ca/ca.crt",
        "KVISIOR_AGENT_TOPIC": "wolfee-agent-v1", "KAFKA_BROKERS": "kafka-0.kafka-headless.wolfee-watcher.svc.cluster.local:9092",
        "AUDIT_READER_CLUSTER_ID": "k8s-test",
        "CERT_SERVER_ADDR": "https://cert-server.wolfee-watcher.svc.cluster.local:8092", "MTLS_REQUIRED": "true",
        "MTLS_CA_FILE": "/etc/wolfee-watcher/pg-ca/internal.crt", "POD_NAMESPACE": NS,
        "KVISIOR_ADDR": ":8080", "KVISIOR_TLS_ADDR": ":8443",
        "KVISIOR_TLS_CERT_FILE": "/tls/tls.crt", "KVISIOR_TLS_KEY_FILE": "/tls/tls.key",
        "KVISIOR_SECURE_COOKIE": "true",
    }
    volume_mounts = [{"name": k, "mountPath": p, "readOnly": True}
                     for k, p in [("tls", "/tls"), ("ca", "/etc/wolfee-watcher/pg-ca")]]
    container = dict(name="edge", image=IMAGE, imagePullPolicy="Never",
                     env=retained + [dict(name=k, value=v) for k, v in values.items()] +
                         [dict(name=k, valueFrom={"secretKeyRef": {"name": name, "key": key}})
                          for k, (name, key) in refs.items()], volumeMounts=volume_mounts,
                     ports=[dict(name="federation", containerPort=8443)],
                     readinessProbe={"httpGet": {"path": "/health", "port": 8080}, "periodSeconds": 5},
                     resources={"requests": {"cpu": "50m", "memory": "64Mi"},
                                "limits": {"cpu": "1", "memory": "384Mi"}},
                     securityContext={"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                      "capabilities": {"drop": ["ALL"]}})
    # This profile reads the journal of the selected control-plane node, including rotations.
    # Only the socket is shared. The network-facing edge cannot open host log files.
    node = os.environ.get("AUDIT_JOURNAL_NODE")
    if not node:
        nodes = json.loads(kubectl("get", "nodes", "-l", "node-role.kubernetes.io/control-plane", "-o", "json"))["items"]
        if len(nodes) != 1:
            raise SystemExit("Set AUDIT_JOURNAL_NODE to the control-plane hostname for this edge")
        node = nodes[0]["metadata"]["labels"]["kubernetes.io/hostname"]
    socket = {"name": "journal-socket", "mountPath": "/run/kvisior-journal"}
    container["volumeMounts"].append(socket)
    reader = dict(name="audit-journal", image=IMAGE, imagePullPolicy="Never",
                  env=[{"name": "KVISIOR_MODE", "value": "audit-journal-reader"},
                       {"name": "NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}}],
                  volumeMounts=[socket, {"name": "journal-files", "mountPath": "/source-audit", "readOnly": True},
                                {"name": "journal-no-token", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": True}],
                  securityContext={"runAsNonRoot": False, "runAsUser": 0, "runAsGroup": 65534,
                                   "readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False,
                                   "capabilities": {"drop": ["ALL"]}},
                  resources={"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"cpu": "1", "memory": "128Mi"}})
    pod = dict(serviceAccountName="kvisior", containers=[container, reader],
               nodeSelector={"kubernetes.io/hostname": node},
               tolerations=[{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"}],
               securityContext={"runAsNonRoot": True, "runAsUser": 65534, "runAsGroup": 65534},
               volumes=[{"name": "journal-socket", "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}},
                        {"name": "journal-no-token", "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}},
                        {"name": "journal-files", "hostPath": {"path": "/var/log/kubernetes", "type": "Directory"}},
                        {"name": "tls", "secret": {"secretName": "kvisior-federation-tls"}},
                        {"name": "ca", "configMap": {"name": APP + "-ca"}}])
    deploy = obj("Deployment", APP, spec=dict(replicas=1, selector={"matchLabels": LABEL},
                 template={"metadata": {"labels": LABEL}, "spec": pod}))
    svc = obj("Service", APP, spec=dict(type="NodePort", externalTrafficPolicy="Local", selector=LABEL,
              ports=[dict(name="federation", port=8443, targetPort=8443, nodePort=30443)]))
    net = obj("NetworkPolicy", APP, spec={"podSelector": {"matchLabels": LABEL}, "policyTypes": ["Ingress"],
              "ingress": [{"from": [{"ipBlock": {"cidr": "62.109.31.6/32"}}],
                           "ports": [{"port": 8443, "protocol": "TCP"}]}]})
    manifest = json.dumps(dict(apiVersion="v1", kind="List", items=[net, deploy, svc]))
    for flags in [["--dry-run=server"], []]:
        subprocess.run(["kubectl", "-n", NS, "apply", "--server-side", "--field-manager=wolfee-edge",
                        *flags, "-f", "-"], input=manifest, text=True, check=True)


if __name__ == "__main__":
    main()
