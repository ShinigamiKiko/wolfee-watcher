# Wolfee-Watcher Sensor

Sensor collects Kubernetes resource snapshots, evaluates enabled deployment alert rules, serves pod logs and routes forensic requests to the watcher on the pod's node.

## Run locally

From the repository root, use a kubeconfig with permission to list the resources collected by the sensor.

```bash
SENSOR_ROLE=leader go run ./sensor/cmd/sensor -kubeconfig ~/.kube/config
```

`SENSOR_ROLE=leader` runs the collector directly for a single instance. In the default `auto` mode, replicas elect a collector using a Kubernetes Lease. The `follower` role serves requests using the shared snapshot cache. Set `KVISIOR_URL` and the matching `INTERNAL_PUSH_SECRET` to use shared snapshots, historical logs and deployment alert rules. Set `SENSOR_KUBELET_LOGS_ONLY=true` to serve pod log requests and exports directly from kubelet while keeping the shared snapshot cache.

| Flag | Purpose | Default |
| --- | --- | --- |
| `-kubeconfig` | Select one kubeconfig file | Use `KUBECONFIG`, then `~/.kube/config`, then in-cluster credentials |
| `-addr` | Set the API listen address | `0.0.0.0:8080` |
| `-interval` | Set the snapshot collection interval | `60s` |

The API serves snapshots at `/api/snapshot`, pod logs at `/api/pods/{namespace}/{name}/logs` and statistics at `/stats`. A separate listener exposes `/health` on port 8081.
