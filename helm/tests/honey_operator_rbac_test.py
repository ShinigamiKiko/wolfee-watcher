#!/usr/bin/env python3
import subprocess
import unittest
from pathlib import Path

import yaml

CHART = Path(__file__).resolve().parents[1]
RELEASE = "wolfee-watcher"
ROLE_NAME = f"{RELEASE}-honey-operator"


def render(*values):
    command = [
        "helm", "template", RELEASE, str(CHART),
        "--namespace", "wolfee-watcher",
        "--set", "global.internalPushSecretSkipValidation=true",
        "--set", "networkPolicy.nodeCIDRs={10.0.0.0/8}",
    ]
    for value in values:
        command.extend(["--set", value])
    output = subprocess.check_output(command, text=True)
    return [doc for doc in yaml.safe_load_all(output) if doc]


def named(docs, kind, name):
    return [doc for doc in docs if doc.get("kind") == kind and doc.get("metadata", {}).get("name") == name]


class HoneyOperatorRBACRenderTest(unittest.TestCase):
    def assert_honey_rules(self, roles):
        expected = {
            ("", "pods", "get"), ("", "pods", "list"), ("", "pods", "create"), ("", "pods", "delete"),
            ("", "pods/log", "get"),
            ("", "services", "get"), ("", "services", "list"), ("", "services", "create"), ("", "services", "delete"),
            ("", "configmaps", "get"), ("", "configmaps", "list"), ("", "configmaps", "create"), ("", "configmaps", "delete"),
            ("networking.k8s.io", "networkpolicies", "get"), ("networking.k8s.io", "networkpolicies", "list"),
            ("networking.k8s.io", "networkpolicies", "create"), ("networking.k8s.io", "networkpolicies", "delete"),
        }
        actual = set()
        for role in roles:
            for rule in role["rules"]:
                for group in rule.get("apiGroups", []):
                    for resource in rule.get("resources", []):
                        for verb in rule.get("verbs", []):
                            actual.add((group, resource, verb))
        self.assertEqual(expected, actual)

    def assert_service_account_subjects(self, bindings):
        for binding in bindings:
            self.assertEqual("Role", binding["roleRef"]["kind"])
            self.assertEqual(ROLE_NAME, binding["roleRef"]["name"])
            self.assertEqual(
                [{"kind": "ServiceAccount", "name": "honey-operator", "namespace": "wolfee-watcher"}],
                binding["subjects"],
            )

    def test_default_dos_test_namespace_only(self):
        docs = render()
        deployment = named(docs, "Deployment", "honey-operator")[0]
        env = {item["name"]: item for item in deployment["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual("dos-test", env.get("HONEYPOT_ALLOWED_NAMESPACES", {}).get("value"))
        self.assertEqual("metadata.namespace", env.get("POD_NAMESPACE", {}).get("valueFrom", {}).get("fieldRef", {}).get("fieldPath"))

        self.assertEqual([], named(docs, "ClusterRole", ROLE_NAME))
        self.assertEqual([], named(docs, "ClusterRoleBinding", ROLE_NAME))
        roles = named(docs, "Role", ROLE_NAME)
        bindings = named(docs, "RoleBinding", ROLE_NAME)
        self.assertEqual(["dos-test"], [role["metadata"]["namespace"] for role in roles])
        self.assertEqual(["dos-test"], [binding["metadata"]["namespace"] for binding in bindings])
        self.assert_honey_rules(roles)
        self.assert_service_account_subjects(bindings)

    def test_multiple_allowed_namespaces(self):
        docs = render("honeyOperator.allowedNamespaces={team-a,team-b}")
        deployment = named(docs, "Deployment", "honey-operator")[0]
        env = {item["name"]: item for item in deployment["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual("team-a,team-b", env.get("HONEYPOT_ALLOWED_NAMESPACES", {}).get("value"))

        roles = named(docs, "Role", ROLE_NAME)
        bindings = named(docs, "RoleBinding", ROLE_NAME)
        self.assertEqual({"team-a", "team-b"}, {role["metadata"]["namespace"] for role in roles})
        self.assertEqual({"team-a", "team-b"}, {binding["metadata"]["namespace"] for binding in bindings})
        self.assertEqual(2, len(roles))
        self.assertEqual(2, len(bindings))
        self.assertEqual([], named(docs, "ClusterRole", ROLE_NAME))
        self.assertEqual([], named(docs, "ClusterRoleBinding", ROLE_NAME))
        self.assert_honey_rules(roles)
        self.assert_service_account_subjects(bindings)


if __name__ == "__main__":
    unittest.main()
