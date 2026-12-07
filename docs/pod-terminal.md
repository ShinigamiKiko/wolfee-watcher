# Pod terminal

In **Forensics**, open a running pod, choose **Terminal**, select a running container and press **Start terminal**. The terminal opens inside the current Forensics tab. Kubernetes checks `/bin/bash` and `/bin/sh` with a fixed no-op, then starts the first available shell with an interactive TTY. Close the terminal, type `exit` or choose **Disconnect** to end the exec stream. On disconnect the backend checks the original container and signals the registered shell, using a per-session marker to guard against PID reuse. If the API becomes unreachable or permission is withdrawn during cleanup, the edge logs an unconfirmed cleanup. If the edge process is killed abruptly, it cannot run its cleanup. Processes detached by a command, or explicitly substituted for the shell with exec, follow the container's own process lifecycle.

## Enable on an edge

The default chart grants no terminal access. In the root chart, grant a named Kvisior administrator access to a specific existing namespace. Use namespaces where that operator may access **every running application container**, including its files and mounted credentials.

```yaml
ui:
  terminal:
    grants:
      "hub:<subject>": [team-staging]
```

Resolve the subject in the account database of the intended issuer. Use the prefix `hub:` for the paired hub or `edge:` for local access. Password changes, including administrator resets, require an operator to reissue the grant. Kubernetes logs the issuer-qualified subject. To obtain it without exporting password verifiers, run this query for the intended account.

```sql
SELECT username, encode(sha256(convert_to(id || ':' || left(password_hash,29), 'UTF8')), 'hex') AS subject
FROM admin_users WHERE username = 'alice' AND length(password_hash) = 60;
```

Open Kvisior over HTTPS. The pod picker obtains live container IDs from Kubernetes. Each exec checks the selected pod UID, container name, ID and running state again. After attaching, the bootstrap waits for a second identity check before it starts an interactive shell or accepts user input. Kubernetes addresses exec requests by pod name and provides no atomic UID precondition. The fixed probes and bootstrap can reach a replacement during a concurrent restart, and checks depend on the container status reported by Kubernetes.

The chart allows the Kvisior service account to impersonate only the listed synthetic users. A namespaced Role grants each selected user `get` on pods and `create` on `pods/exec`. Kubernetes audit records include the impersonated identity `wolfee-terminal:<installation namespace>:<release>:<issuer>:<subject>`. Keep these identities free of other role bindings. Kvisior logs the target and session lifecycle. Input and output are not recorded.

Each edge replica allows two concurrent sessions per user and twelve in total. The idle timeout is three minutes without terminal input, including while a command is printing output, the hard limit fifteen minutes, and the output limit is 8 MiB per session. A lost connection requires a fresh session. Browser sessions are checked every fifteen seconds.

## Connect a hub

On a hub, the browser connects to the same HTTPS origin. The selected cluster must be enabled in the registry. The hub rechecks both cluster availability and the administrator session during use. Configure a separate, randomly generated key of at least 32 bytes per edge. Store the key outside Git. On the edge, set `ui.terminal.edgeKeySecret` to an existing Secret in the installation namespace containing the key under `key`. On the hub, set `ui.terminal.peersSecret` to an existing Secret with a `peers.json` entry. For a hub running outside Helm, supply its contents in `KVISIOR_TERMINAL_PEERS`.

```json
{"staging":{"url":"https://edge.example.org:8443","key":"<the dedicated random key for staging>"}}
```

Use a verified edge TLS endpoint with WebSocket upgrades enabled and the certificate authority trusted by the hub's federation transport (`KVISIOR_FEDERATION_CA_FILE` for a private CA). TLS must reach the edge listener for delegated requests. Keep the hub's ordinary federation credentials separate from these keys. Rotate the paired keys together. Helm injects these Secrets as environment variables. Restart the edge and hub workloads after updating the Secrets, wait for both rollouts to finish and open a fresh session to verify the new key. Local edge access works without a pairing key.
