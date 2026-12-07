# Live stand tests

These tests use Chromium to open the real Block Policies page. The Kubernetes
context and the cluster selected in the hub must point to the same test cluster.
The tests create disposable namespaces, pods, admission policies and bindings.
Policy enforcement checks use server-side dry runs. The test removes its objects
after each case using Kubernetes UID preconditions for cluster-scoped resources.

Install the Python Playwright package and Chromium in the test environment.
An existing Chrome installation can be selected with WOLFEE_CHROME. Supply
Playwright storage state from an authenticated test administrator session. Keep
this file outside the repository. Use a single dash for WOLFEE_STORAGE_STATE
to pass the JSON on standard input instead.

~~~sh
export WOLFEE_E2E_URL=https://hub.example.org
export WOLFEE_CLUSTER=test-cluster
export WOLFEE_KUBE_CONTEXT=test-context
export WOLFEE_STORAGE_STATE=/path/to/test-session.json
python tests/e2e/test_stand.py
~~~

For clusters administered over SSH, set WOLFEE_KUBE_SSH to the SSH destination
where Python 3 and kubectl are available. For a test CA, trust it in Chromium or set
WOLFEE_TLS_SPKI to the verified base64 SHA-256 public key pin for the test hub.

- **Admission policies.** Create an external ValidatingAdmissionPolicy and binding
  with kubectl while the registry is open. Verify discovery, namespace, policy
  details, enforcement and disappearance after deletion. Create another policy
  with the UI form and verify both Kubernetes UIDs, the admission decision and
  the alert returned by the UI backend.
- **External Kyverno policy.** When the Kyverno Policy CRD is installed, create
  a namespaced audit-only policy with kubectl and verify that it appears
  automatically in the UI as read-only. Otherwise this case reports a skip.
- **Falco event delivery.** Run the Falco Event Generator 0.13.0 actions
  helper.ExecLs, helper.RunShell and syscall.RunShellUntrusted once each in
  three non-root pods. Check generator completion, including the subprocess of
  RunShellUntrusted, and look for httpd, sh and ls executable events in the
  Forensics API for each namespace, pod and UID. The image must be available
  to the cluster and the cluster must collect executable events.

Run an individual case by passing its name, for example
~~~
python tests/e2e/test_stand.py Stand.test_falco_exec_in_three_pods
~~~

## Console-created policies

With Kyverno installed, apply [the sample manifests](fixtures/console-policies.yaml)
to a test cluster with `kubectl apply -f tests/e2e/fixtures/console-policies.yaml`.
Open **Block Policies** and search for `console-`. In `policy-console-test`,
`console-deny-nodeport` denies NodePort Services and `console-require-owner`
requires a nonempty `owner` label on ConfigMaps. Both rules support server-side dry runs.
