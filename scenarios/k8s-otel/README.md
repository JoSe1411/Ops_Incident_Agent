# Kubernetes break scenarios, third app (OpenTelemetry Astronomy Shop on kind)

The Astronomy Shop is the OpenTelemetry project's demo store (Apache 2.0, github.com/open-telemetry/opentelemetry-demo,
`kubernetes/opentelemetry-demo.yaml` at tag 2.1.3, images 2.0.2). It is the big app of K4 (MASTER_PLAN §19.10): 23
Deployments in about a dozen languages, Kafka, Valkey, feature flags and a full monitoring stack. The agent was
not changed for it, and its score is reported apart from the other apps.

The manifest names its namespace, so the app always runs in `otel-demo`. Customers reach the shop through
`frontend-proxy` (Envoy), which sends `/api/...` to `frontend` (Next.js), which calls the other services over gRPC.

## Running
    KUBE_APP=astronomy uv run ops-agent k8s-setup
    KUBE_APP=astronomy uv run ops-agent k8s-run ot-svc-01 --break-only   # break it and check the fault shows
    KUBE_APP=astronomy uv run ops-agent k8s-run --baseline                # all 12, with the agent

It needs about 6 GB of memory for the cluster, and OpenSearch wants `vm.max_map_count=262144` on the host.
Its Grafana dashboards ConfigMap is over 256 KB, so it is applied with `--server-side` (`server_side` in config.toml).
On GitHub: Actions > Practice run > Run workflow, app `astronomy`. Results go to `data/eval/k8s/<time>-astronomy/`.

## Fields
As in `scenarios/k8s-bookinfo/README.md`. Pods are labelled `opentelemetry.io/name`, so `outage` names the
label (`opentelemetry.io/name=cart`). Page checks read the shop's API through `frontend-proxy:8080` and use
`lacks`: the healthy answer holds a product id, a cart, the currency list, an ad or recommendations.

`_generate.py` rebuilds the JSON files.
