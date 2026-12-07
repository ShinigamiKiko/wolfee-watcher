"""Opt-in live tests. See README.md for the required environment."""

import json
import os
import re
import secrets
import subprocess
import sys
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from kube import Kubectl


ADMISSION = "admissionregistration.k8s.io/v1"
RESOURCES = {
    "ValidatingAdmissionPolicy": "validatingadmissionpolicies",
    "ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings",
}
FALCO_IMAGE = "docker.io/falcosecurity/event-generator:0.13.0"
FALCO_ACTIONS = {"helper.ExecLs", "helper.RunShell"}


def delete_owned(kube, obj):
    kind, meta = obj["kind"], obj["metadata"]
    path = ("/api/v1/namespaces/" if kind == "Namespace" else
            f"/apis/{ADMISSION}/{RESOURCES[kind]}/") + meta["name"]
    result = kube("delete", "--raw", path, "-f", "-", check=False, body={
        "apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": meta["uid"]},
    })
    if result.returncode and "(NotFound)" not in result.stderr:
        raise RuntimeError(f"cleanup {kind}/{meta['name']}: {result.stderr.strip()}")


def retry(check, timeout, description):
    end = time.monotonic() + timeout
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"Timed out waiting for {description}")
        time.sleep(2)


@unittest.skipUnless(os.environ.get("WOLFEE_E2E_URL"), "set WOLFEE_E2E_URL to run live tests")
class Stand(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright

        cls.url = os.environ["WOLFEE_E2E_URL"].rstrip("/")
        if urlsplit(cls.url).scheme != "https":
            raise ValueError("An HTTPS hub URL is required")
        cls.cluster = os.environ["WOLFEE_CLUSTER"]
        cls.kube = Kubectl()
        cls.addClassCleanup(cls.kube.close)
        state = os.environ["WOLFEE_STORAGE_STATE"]
        if state == "-":
            state = json.load(sys.stdin)
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        args = []
        if pin := os.environ.get("WOLFEE_TLS_SPKI"):
            args.append("--ignore-certificate-errors-spki-list=" + pin)
        browser = pw.chromium.launch(executable_path=os.environ.get("WOLFEE_CHROME"), args=args)
        cls.addClassCleanup(browser.close)
        cls.browser_ctx = browser.new_context(storage_state=state)
        cls.addClassCleanup(cls.browser_ctx.close)
        cls.browser_ctx.add_init_script(
            "if(location.origin === " + json.dumps(cls.url) + ") localStorage.setItem('ww.cluster',"
            + json.dumps(cls.cluster) + ");")

    def setUp(self):
        self.page = self.browser_ctx.new_page()
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(20000)
        self.page.goto(self.url + "/block-policy", wait_until="domcontentloaded")
        self.page.get_by_role("heading", name="Block Policies", exact=True).wait_for()
        self.ns = "ww-e2e-" + secrets.token_hex(6)
        self.create({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": self.ns}})

    def create(self, manifest):
        meta = manifest["metadata"]
        meta.setdefault("labels", {})["e2e.wolfee-watcher.io/run"] = self.ns
        try:
            obj = json.loads(self.kube("create", "-f", "-", "-o", "json", body=manifest).stdout)
        except (RuntimeError, subprocess.TimeoutExpired):
            kind = manifest["kind"]
            ns_args = ["-n", meta["namespace"]] if "namespace" in meta else []
            existing = self.kube("get", kind, meta["name"], *ns_args, "--ignore-not-found", "-o", "json").stdout
            if not existing.strip():
                raise
            obj = json.loads(existing)
            if obj["metadata"].get("labels", {}).get("e2e.wolfee-watcher.io/run") != self.ns:
                raise
        if obj["kind"] in {*RESOURCES, "Namespace"}:
            self.addCleanup(delete_owned, self.kube, obj)
        return obj

    def api(self, path):
        return self.page.evaluate("""async ([path, cluster]) => {
          const r = await fetch(path, {headers: {'X-Cluster-ID': cluster}});
          if (!r.ok) throw Error(path.split('?')[0] + ' HTTP ' + r.status);
          return await r.json();
        }""", [path, self.cluster])

    def test_external_and_ui_policies(self):
        from playwright.sync_api import expect

        ext, managed = self.ns + "-external", self.ns + "-ui"
        search = self.page.get_by_role("searchbox", name="Search policies")
        search.fill(ext)
        def row(name):
            return self.page.get_by_role("button", name=re.compile(re.escape(name) + r"\b"))
        expect(row(ext)).to_have_count(0)
        selector = {"matchLabels": {"kubernetes.io/metadata.name": self.ns}}
        message = "External E2E ConfigMap check"
        external = self.create({
            "apiVersion": ADMISSION, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": ext},
            "spec": {"matchConstraints": {"namespaceSelector": selector, "resourceRules": [{
                "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["configmaps"],
            }]}, "validations": [{"expression": "object.metadata.name != 'blocked-sample'", "message": message}]},
        })
        binding = self.create({
            "apiVersion": ADMISSION, "kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": ext},
            "spec": {"policyName": ext, "matchResources": {"namespaceSelector": selector}, "validationActions": ["Deny"]},
        })
        expect(row(ext)).to_contain_text("Deny", timeout=75000)
        expect(row(ext)).to_contain_text("ns/" + self.ns)
        row(ext).click()
        expect(self.page.get_by_text(message, exact=True)).to_be_visible()
        expect(self.page.get_by_role("button", name="Delete policy")).to_have_count(0)
        policies = self.api("/api/block-policies")["policies"]
        self.assertIn(external["metadata"]["uid"], {p["metadata"]["uid"] for p in policies})
        config = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"namespace": self.ns, "name": "allowed-sample"}}
        self.dry_run(config)
        config["metadata"]["name"] = "blocked-sample"
        self.expect_denial(config, ext)
        print("External policy discovered in open tab; namespace, CEL message, allow and deny verified.", flush=True)

        self.page.get_by_role("button", name="Create policy", exact=True).click()
        dialog = self.page.get_by_role("dialog", name="Create policy")
        dialog.get_by_label("Policy name").fill(managed)
        dialog.get_by_text("NS", exact=True).click()
        dialog.get_by_placeholder("payments").fill(self.ns)
        dialog.locator('label:has(input[value="hostpid"])').click()
        dialog.get_by_label("Create an alert for each policy hit").set_checked(True)
        with self.page.expect_response(lambda r: r.url.endswith("/api/block-policies") and r.request.method == "POST") as result:
            dialog.get_by_role("button", name="Create policy").click()
        response = result.value
        self.assertEqual(response.status, 201, f"policy creation returned HTTP {response.status}")
        pair = response.json()
        pair["policy"]["kind"] = "ValidatingAdmissionPolicy"
        pair["binding"]["kind"] = "ValidatingAdmissionPolicyBinding"
        for obj in (pair["policy"], pair["binding"]):
            self.addCleanup(delete_owned, self.kube, obj)
        for obj in (pair["policy"], pair["binding"]):
            live = json.loads(self.kube("get", RESOURCES[obj["kind"]], obj["metadata"]["name"], "-o", "json").stdout)
            self.assertEqual(live["metadata"]["uid"], obj["metadata"]["uid"])
        self.assertEqual(pair["binding"]["spec"]["policyName"], managed)
        expect(row(managed)).to_contain_text("ns/" + self.ns)
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "admission-sample", "namespace": self.ns},
               "spec": {"containers": [{"name": "sample", "image": "busybox:1.36"}]}}
        self.dry_run(pod)
        pod["spec"]["hostPID"] = True
        self.expect_denial(pod, managed)
        hits = "/api/block-policies/activity?" + urlencode({"policy": managed})
        retry(lambda: any(i.get("namespace") == self.ns and i.get("alert") for i in self.api(hits)["items"]),
              90, f"alert for {managed}")
        print("UI-created policy and binding persisted; allowed Pod, policy denial and alert verified.", flush=True)

        search.fill(ext)
        expect(row(ext)).to_be_visible()
        delete_owned(self.kube, binding)
        delete_owned(self.kube, external)
        expect(row(ext)).to_have_count(0, timeout=75000)
        search.fill(managed)
        expect(row(managed)).to_be_visible()
        print("External deletion reflected in the same tab; managed policy remains visible.", flush=True)

    def dry_run(self, manifest):
        self.kube("create", "--dry-run=server", "-f", "-", body=manifest)

    def expect_denial(self, manifest, policy):
        def denied():
            r = self.kube("create", "--dry-run=server", "-f", "-", body=manifest, check=False)
            if not r.returncode:
                return False
            self.assertIn(policy, r.stderr, r.stderr)
            return True
        retry(denied, 25, f"admission denial attributed to {policy}")

    def test_external_kyverno_policy(self):
        from playwright.sync_api import expect

        resources = self.kube("api-resources", "--api-group=kyverno.io", "-o", "name").stdout.splitlines()
        if "policies.kyverno.io" not in resources:
            self.skipTest("Kyverno Policy CRD is not installed")
        name = self.ns + "-kyverno"
        self.page.get_by_role("searchbox", name="Search policies").fill(name)
        row = self.page.get_by_role("button", name=re.compile(re.escape(name) + r"\b"))
        expect(row).to_have_count(0)
        self.create({
            "apiVersion": "kyverno.io/v1", "kind": "Policy", "metadata": {"name": name, "namespace": self.ns},
            "spec": {"background": False, "validationFailureAction": "Audit", "rules": [{
                "name": "check-e2e-label",
                "match": {"any": [{"resources": {"kinds": ["ConfigMap"]}}]},
                "validate": {"message": "E2E label check", "pattern": {"metadata": {"labels": {"e2e": "true"}}}},
            }]},
        })
        expect(row).to_contain_text("Kyverno", timeout=75000)
        expect(row).to_contain_text("ns/" + self.ns)
        row.click()
        expect(self.page.get_by_text("Read-only Kyverno policy.", exact=True)).to_be_visible()
        expect(self.page.get_by_role("heading", name=name, exact=True)).to_be_visible()

    def test_falco_exec_in_three_pods(self):
        pods = {}
        for i in range(3):
            name = f"falco-{i}"
            obj = self.create({
                "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": self.ns},
                "spec": {"automountServiceAccountToken": False, "restartPolicy": "Never", "activeDeadlineSeconds": 90,
                         "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}},
                         "containers": [{"name": "generator", "image": FALCO_IMAGE, "imagePullPolicy": "IfNotPresent",
                             "args": ["run", "--all", r"^(helper\.(ExecLs|RunShell)|syscall\.RunShellUntrusted)$", "--logformat=json"],
                             "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                             "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}]}],
                         "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "16Mi"}}]},
            })
            pods[name] = obj["metadata"]["uid"]
        for pod, uid in pods.items():
            def completed():
                obj = json.loads(self.kube("get", "pod", "-n", self.ns, pod, "-o", "json").stdout)
                self.assertEqual(obj["metadata"]["uid"], uid)
                phase = obj["status"]["phase"]
                self.assertNotEqual(phase, "Failed", str(obj["status"].get("containerStatuses")))
                return phase == "Succeeded"
            retry(completed, 120, f"{pod} completion")
            lines = self.kube("logs", "-n", self.ns, pod, "-c", "generator").stdout.splitlines()
            actions = [json.loads(line) for line in lines if line.startswith("{")]
            self.assertCountEqual([e.get("action") for e in actions if e.get("msg") == "action executed"], FALCO_ACTIONS)
            self.assertTrue(any(e.get("action") == "syscall.RunShellUntrusted" and e.get("msg") == 'spawn as "httpd"'
                                for e in actions), "missing RunShellUntrusted launch")
            self.assertTrue(any("action executed" in line and "helper.RunShell" in line and "httpd" in line
                                for line in lines), "missing RunShellUntrusted child completion")
            path = "/v1/forensic-events?" + urlencode({"ns": self.ns, "pod": pod, "pod_uid": uid, "limit": 200})
            observed = set()

            def found():
                for e in self.api(path).get("events") or []:
                    self.assertEqual((e.get("namespace"), e.get("pod"), e.get("podUID")), (self.ns, pod, uid))
                    if e.get("syscall") in ("execve", "execveat", "sched_process_exec"):
                        for key in ("process", "execpath"):
                            if e.get(key):
                                observed.add(Path(e[key]).name)
                        pathname = (e.get("args") or {}).get("pathname")
                        if isinstance(pathname, str):
                            observed.add(Path(pathname).name)
                return {"httpd", "ls", "sh"} <= observed
            try:
                retry(found, 150, f"httpd, shell and ls exec events for {pod}/{uid}")
            except AssertionError as exc:
                raise AssertionError(f"{exc}; observed executables: {sorted(observed)}") from exc
            print(f"{self.ns}/{pod} {uid}: three Falco actions completed; matching executables {sorted(observed)}", flush=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
