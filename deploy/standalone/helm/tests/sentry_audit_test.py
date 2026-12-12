import unittest

from honey_operator_rbac_test import named, render


class SentryAuditChartTest(unittest.TestCase):
    def test_registration_in_custom_namespace(self):
        docs = render("global.namespace=observability")
        hooks = named(docs, "ValidatingWebhookConfiguration", "wolfee-watcher-sentry-audit")[0]["webhooks"]
        cert = named(docs, "Secret", "sentry-audit-tls")[0]
        self.assertEqual(cert["metadata"]["namespace"], "observability")
        self.assertEqual({hook["clientConfig"]["service"]["path"] for hook in hooks}, {"/validate", "/events"})
        for hook in hooks:
            self.assertEqual(hook["clientConfig"]["service"]["namespace"], "observability")
            self.assertEqual(hook["clientConfig"]["caBundle"], cert["data"]["ca.crt"])
            self.assertEqual(hook["sideEffects"], "NoneOnDryRun")
        for doc in docs:
            if doc["kind"] in {"ClusterRoleBinding", "RoleBinding"}:
                self.assertFalse(any(s.get("name") == "sentry-audit" for s in doc.get("subjects", [])))

    def test_single_writer_on_federated_edge(self):
        docs = render(
            "ui.agentEdge.enabled=true", "ui.agentEdge.cluster=unit",
            "ui.agentEdge.hubURL=https://example.invalid", "ui.agentEdge.keySecret=edge",
            "ui.agentEdge.caConfigMap=edge-ca", "ui.agentEdge.topic=agents",
            "ui.agentEdge.certServer=https://cert-server:8092", "postgres.enabled=false",
            "sensor.replicaCount=1", "scannerAgent.replicaCount=1", "sentryAudit.replicaCount=1", "sentryAudit.auditLog.enabled=true",
        )
        for name in ("sensor", "sentry-audit", "scanner-agent"):
            spec = named(docs, "Deployment", name)[0]["spec"]
            self.assertEqual(spec["strategy"], {"type": "Recreate"})
            pod = spec["template"]["spec"]
            container = pod["containers"][0]
            env = {e["name"]: e.get("value") for e in container["env"]}
            mount = next(v for v in container["volumeMounts"] if v["name"] == "delivery")
            self.assertEqual(mount["mountPath"], env["DELIVERY_SPOOL_DIR"])
            volume = next(v for v in pod["volumes"] if v["name"] == "delivery")
            self.assertEqual(volume["persistentVolumeClaim"]["claimName"], "delivery-" + name)
            if name == "sensor":
                self.assertEqual(env["CLUSTER_ID"], "unit")
                self.assertEqual(env["SENSOR_KUBELET_LOGS_ONLY"], "true")
        reader = named(docs, "DaemonSet", "sentry-audit-log")[0]["spec"]["template"]["spec"]
        env = {e["name"]: e.get("value") for e in reader["containers"][0]["env"]}
        self.assertEqual(env["AUDIT_POLICY_RELAY"], "true")
        self.assertEqual(env["KVISIOR_PUSH_URL"], "https://kvisior:8443")

    def test_authentication_and_https_delivery(self):
        for overrides, credential in [((), "WEBHOOK_CLIENT_CA_FILE"), (("sentryAudit.webhookClientCIDRs={192.0.2.1/32}",), "WEBHOOK_CLIENT_CIDRS")]:
            docs = render("sentryAudit.auditLog.enabled=true", *overrides)
            for kind, name in [("Deployment", "sentry-audit"), ("DaemonSet", "sentry-audit-log")]:
                pod = named(docs, kind, name)[0]["spec"]["template"]["spec"]
                env = {e["name"]: e.get("value") for e in pod["containers"][0]["env"]}
                self.assertEqual(env["KVISIOR_PUSH_URL"], "https://kvisior-ui:8443")
                ca = next(v for v in pod["volumes"] if v["name"] == "kvisior-ca")
                self.assertEqual(ca["secret"]["items"], [{"key": "ca.crt", "path": "ca.crt"}])
                if kind == "Deployment":
                    self.assertIn(credential, env)
                    self.assertEqual(env["KVISIOR_URL"], env["KVISIOR_PUSH_URL"])
            ports = named(docs, "Service", "kvisior-ui")[0]["spec"]["ports"]
            self.assertIn(8443, [p["port"] for p in ports])
            policy = named(docs, "NetworkPolicy", "wolfee-watcher-kvisior")[0]
            ingress = next(rule for rule in policy["spec"]["ingress"] if any(p["port"] == 8443 for p in rule["ports"]))
            self.assertEqual(set(ingress["from"][0]["podSelector"]["matchExpressions"][0]["values"]), {"sentry-audit", "sentry-audit-log"})


if __name__ == "__main__":
    unittest.main()
