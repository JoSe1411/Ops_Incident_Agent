# Kubernetes break scenarios, second app (Bookinfo on kind)

Bookinfo is Istio's sample book store (Apache 2.0, github.com/istio/istio, `samples/bookinfo/platform/kube/bookinfo.yaml`
at tag 1.24.2, images 1.20.2). It runs here without Istio. It is the unseen second app of K4 (MASTER_PLAN §19.10):
the agent was not changed for it, and its score is reported apart from the Online Boutique score.

The app: `productpage` (Python) shows a book page; it calls `details` (Ruby) and `reviews` (Java), and
`reviews` v2 and v3 call `ratings` (Node). v1 shows no stars, v2 black stars, v3 red stars.

## Running
    KUBE_APP=bookinfo uv run ops-agent k8s-setup
    KUBE_APP=bookinfo uv run ops-agent k8s-run bi-svc-01 --break-only   # break it and check the fault shows
    KUBE_APP=bookinfo uv run ops-agent k8s-run --baseline                # all 10, with the agent

On GitHub: Actions > Practice run > Run workflow, app `bookinfo`. Results go to `data/eval/k8s/<time>-bookinfo/`.

## Fields
As in `scenarios/k8s/README.md`, plus `shows`: checks that the fault reaches what they look at.
`{"page": "productpage:9080/productpage", "has": text}` fetches the customer's page six times through the
API server (a Service spreads requests over its pods); `{"kubectl": [...], "has" or "lacks": text}` reads
a kubectl command in the app's namespace. Errors count as output. A scenario's fault shows when every check
is false on the healthy app and true once it is broken. A patch `body` that is a list is a JSON patch.

`_generate.py` rebuilds the JSON files.
