import unittest

import yaml

from honey_operator_rbac_test import named, render


def tracee(*overrides):
    docs = render("tracee.enabled=true", *overrides)
    policies = named(docs, "ConfigMap", "tracee-policy")[0]["data"]
    pod = named(docs, "DaemonSet", "tracee")[0]["spec"]["template"]["spec"]
    return policies, pod["containers"][0]


class TraceeChartTest(unittest.TestCase):
    def test_heartbeat_is_separate_and_version_specific(self):
        policies, sensor = tracee("tracee.image.tag=0.24.1")
        other, upgraded = tracee("tracee.image.tag=custom")
        self.assertEqual(policies["wolfee-watcher.yaml"], other["wolfee-watcher.yaml"])
        self.assertNotIn("heartbeat.yaml", other)
        self.assertNotIn("--policy=/policies/heartbeat.yaml", upgraded["args"])
        self.assertIn("--server=healthz", sensor["args"])
        self.assertEqual([a for a in sensor["args"] if a.startswith("--policy=")], [
            "--policy=/policies/wolfee-watcher.yaml", "--policy=/policies/heartbeat.yaml",
        ])
        rules = yaml.safe_load(policies["heartbeat.yaml"])["spec"]["rules"]
        events = [event for rule in rules for event in rule["event"].split(",")]
        self.assertEqual([e for e in events if not e.startswith("-")], ["default"])
        # 41 public core events and 30 bundled signatures in aquasec/tracee:0.24.1.
        self.assertEqual(len(set(events[1:])), 71)

    def test_extended_sensor_pins_image_and_preserves_heartbeat(self):
        digest = "sha256:" + "ab" * 32
        policies, sensor = tracee(
            "tracee.image.repository=localhost/tracee",
            "tracee.image.tag=extended",
            "tracee.image.digest=" + digest,
            "tracee.filePermission=true",
        )
        self.assertEqual(sensor["image"], "localhost/tracee@" + digest)
        self.assertIn("heartbeat.yaml", policies)
        self.assertIn("--policy=/policies/heartbeat.yaml", sensor["args"])
        rules = yaml.safe_load(policies["wolfee-watcher.yaml"])["spec"]["rules"]
        for name in ("vfs_read", "vfs_readv", "security_file_permission"):
            matches = [r for r in rules if r["event"] == name]
            self.assertEqual(len(matches), 1)
            self.assertIn("args.pathname=*/.kube/config", matches[0]["filters"])

    def test_stock_sensor_has_no_permission_event_and_optional_vfs(self):
        policies, sensor = tracee("tracee.vfsReads=false")
        self.assertEqual(sensor["image"], "aquasec/tracee:0.24.1")
        events = {rule["event"] for rule in yaml.safe_load(policies["wolfee-watcher.yaml"])["spec"]["rules"]}
        self.assertFalse(events.intersection({"security_file_permission", "vfs_read", "vfs_readv"}))

    def test_readiness_uses_the_node_local_relay(self):
        for port, overrides in [(3367, ()), (13367, ("tracee.readinessPort=13367",))]:
            docs = render("tracee.enabled=true", *overrides)
            pod = named(docs, "DaemonSet", "tracee")[0]["spec"]["template"]["spec"]
            self.assertTrue(pod["hostNetwork"])
            sensor = pod["containers"][0]
            self.assertIn("--server=http-address=:3366", sensor["args"])
            self.assertIn({"name": "TRACEE_READINESS_PORT", "value": str(port)}, sensor["env"])
            self.assertEqual(sensor["readinessProbe"]["httpGet"],
                             {"host": "127.0.0.1", "port": port, "path": "/readyz"})


if __name__ == "__main__":
    unittest.main()
