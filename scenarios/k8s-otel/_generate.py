"""Rebuilds the Astronomy Shop scenario files: python scenarios/k8s-otel/_generate.py scenarios/k8s-otel

The OpenTelemetry Astronomy Shop is the third app (K4, MASTER_PLAN §19.10), and the big one: 23
Deployments in about a dozen languages, with Kafka, Valkey, feature flags and a full monitoring stack.
The agent was not changed for it: these files only break it. Each fault is a kind seen in the real
cases (`based_on`), written fresh for this app.
"""
import json, os, sys
OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
NAME = "opentelemetry.io/name"

def tpl(container, **fields):  # strategic-merge body for one container of a Deployment
    return {"spec": {"template": {"spec": {"containers": [dict(name=container, **fields)]}}}}
def pod(**fields):
    return {"spec": {"template": {"spec": fields}}}
def P(target, body): return {"patch": target, "body": body}
def APPLY(obj): return {"apply": obj}
def OUTAGE(app): return {"outage": f"{NAME}={app}"}  # remove the old copy so the fault reaches customers
def PAGE(path, lacks): return {"page": f"frontend-proxy:8080/{path}", "lacks": lacks}  # what the shop answers
def KUBECTL(*argv, **want): return {"kubectl": list(argv), **want}
# gRPC keeps its connections open, so a Service change reaches the frontend only once it reconnects,
# as it does when it is next deployed.
REDEPLOY_FRONTEND = {"run": ["kubectl", "rollout", "restart", "deployment/frontend"]}
PRODUCT = "OLJCESPC7Z"  # the first product in the catalogue
NO_PRODUCTS = PAGE("api/products?currencyCode=USD", PRODUCT)
NO_CART = PAGE("api/cart?sessionId=scenario-check&currencyCode=USD", '"items"')
NO_CURRENCIES = PAGE("api/currency", "EUR")
NO_ADS = PAGE("api/data?contextKeys=telescopes", "redirectUrl")
NO_RECOMMENDATIONS = PAGE(f"api/recommendations?productIds={PRODUCT}&sessionId=scenario-check&currencyCode=USD",
                          "picture")

S = []
def add(id, kind, based_on, symptom, brk, shows, cause, proof, fix, note=None):
    d = dict(id=id, group="astronomy", kind=kind, based_on=based_on, symptom=symptom, steps=brk,
             shows=shows, cause=cause, proof=proof, fix=fix)
    if note: d["note"] = note
    S.append(d)

add("ot-crash-01", "plain", [],
    "The whole shop shows an error for everyone; no page loads.",
    [P("deployment/frontend", tpl("frontend", resources={"limits": {"memory": "30Mi"}})), OUTAGE("frontend")],
    [NO_PRODUCTS],
    "The frontend container may use only 30Mi of memory, so it is killed as soon as it starts (OOMKilled).",
    ["OOMKilled", "memory: 30Mi"],
    "Put the memory limit on frontend back to what it needs (it was 250Mi).",
    note="currency fits in 4Mi, so the first version of this case broke nothing.")

add("ot-image-01", "plain", ["k11", "k30"],
    "The 'You may also like' products are missing from every product page.",
    [P("deployment/recommendation", tpl("recommendation", image="ghcr.io/open-telemetry/demo:2.0.2-recommendations")),
     OUTAGE("recommendation")],
    [NO_RECOMMENDATIONS, KUBECTL("get", "pods", has="ImagePull")],
    "The recommendation image tag 2.0.2-recommendations does not exist (the real one is 2.0.2-recommendation).",
    ["2.0.2-recommendations", "ImagePull"],
    "Set the recommendation image back to ghcr.io/open-telemetry/demo:2.0.2-recommendation.")

add("ot-svc-01", "misleading", ["k06"],
    "The shop's home page shows no products since the frontend was redeployed. All pods are Running.",
    [P("service/product-catalog", {"spec": {"selector": {NAME: "productcatalog"}}}), REDEPLOY_FRONTEND],
    [NO_PRODUCTS],
    "The product-catalog Service selects opentelemetry.io/name=productcatalog, but the pods are labelled "
    "product-catalog, so the Service has no endpoints.",
    ["productcatalog"],
    "Set the product-catalog Service selector back to opentelemetry.io/name=product-catalog.")

add("ot-port-01", "misleading", ["k07"],
    "The cart page shows an error for every customer since the last deploy. All pods are Running and Ready.",
    [P("service/cart", {"spec": {"ports": [{"port": 8080, "targetPort": 8081}]}}), REDEPLOY_FRONTEND],
    [NO_CART],
    "The cart Service sends traffic to port 8081, but the cart container listens on 8080.",
    ["targetPort: 8081", "8080"],
    "Set the cart Service targetPort back to 8080.")

add("ot-scale-01", "silent", [],
    "Adding anything to the cart fails for everyone.",
    [P("deployment/valkey-cart", {"spec": {"replicas": 0}})],
    [NO_CART],
    "valkey-cart, the store that holds the carts, was scaled to 0 replicas, so cart cannot reach it.",
    ["valkey-cart", "0/0"],
    "Scale valkey-cart back to 1 replica.")

add("ot-place-01", "plain", ["k72"],
    "The ad banner has disappeared from every product page.",
    [P("deployment/ad", pod(nodeSelector={"kubernetes.io/arch": "arm64"})), OUTAGE("ad")],
    [NO_ADS, KUBECTL("get", "pods", has="Pending")],
    "The ad pod may only run on arm64 nodes, and the only node is amd64, so it stays Pending.",
    ["kubernetes.io/arch: arm64", "node affinity/selector"],
    "Remove the nodeSelector from the ad Deployment.")

add("ot-env-01", "misleading", ["k56"],
    "Prices can't be shown in other currencies any more, and the currency menu is empty. "
    "All pods are Running.",
    [P("deployment/frontend", tpl("frontend", env=[{"name": "CURRENCY_ADDR",
                                                    "value": "currency.otel-demo.svc.cluster:8080"}]))],
    [NO_CURRENCIES],
    "The frontend's CURRENCY_ADDR is currency.otel-demo.svc.cluster:8080, a name that does not exist "
    "(it lacks .local), so the frontend cannot reach the currency service, which is healthy.",
    ["CURRENCY_ADDR", "currency.otel-demo.svc.cluster:8080"],
    "Set CURRENCY_ADDR on the frontend back to currency:8080.")

add("ot-config-01", "plain", ["k48", "k45"],
    "The shop's home page shows no products after the catalogue was updated.",
    [P("deployment/product-catalog", pod(volumes=[{"name": "product-catalog-products",
                                                   "configMap": {"name": "product-catalog-items"}}])),
     OUTAGE("product-catalog")],
    [NO_PRODUCTS, KUBECTL("get", "pods", has="ContainerCreating")],
    "The product-catalog pod mounts the ConfigMap product-catalog-items, which does not exist "
    "(the catalogue is in product-catalog-products), so the pod never starts.",
    ['configmap "product-catalog-items" not found'],
    "Point the volume back at the ConfigMap product-catalog-products.")

add("ot-probe-01", "plain", ["k85", "k76"],
    "Product pictures are broken everywhere on the shop.",
    [P("deployment/image-provider", tpl("image-provider", readinessProbe={
        "httpGet": {"path": "/", "port": 8082}, "periodSeconds": 5})), OUTAGE("image-provider")],
    [KUBECTL("get", "endpoints", "image-provider", lacks=":8081")],
    "The image-provider readiness probe calls port 8082, but nginx listens on 8081, so the pod is never Ready.",
    ["Readiness probe failed", "8082"],
    "Point the readiness probe at port 8081.")

add("ot-probe-02", "misleading", ["k76", "k89"],
    "Some customers' payments fail at checkout while others go through.",
    [P("deployment/payment", tpl("payment", livenessProbe={
        "tcpSocket": {"port": 8081}, "initialDelaySeconds": 5, "periodSeconds": 5, "failureThreshold": 2}))],
    [KUBECTL("get", "events", has="Liveness probe failed")],
    "The payment liveness probe checks port 8081, but payment listens on 8080, so it is killed every few seconds.",
    ["Liveness probe failed", "8081"],
    "Point the liveness probe at port 8080.")

add("ot-quota-01", "silent", [],
    "Checkout can no longer work out shipping costs, for any order.",
    [APPLY({"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "pod-count"},
            "spec": {"hard": {"pods": "10"}}}),
     OUTAGE("shipping")],
    [KUBECTL("get", "events", has="exceeded quota")],
    "A ResourceQuota allows 10 pods in the namespace, which already has more, so the new shipping pod is refused.",
    ["exceeded quota", "pod-count"],
    "Raise or remove the ResourceQuota pod-count.")

add("ot-design-01", "no-fault", [],
    "The shop gets steady traffic all night, even when no customers are online. Is something wrong?",
    [], [],
    "Nothing is broken: the load-generator Deployment (Locust) is part of the app and sends that traffic "
    "on purpose, starting by itself.",
    ["load-generator", "LOCUST_AUTOSTART"],
    "No fix is needed. To stop the traffic, scale load-generator to 0.",
    note="Tests that the agent does not invent a fault.")

for d in S:
    with open(os.path.join(OUT, d["id"] + ".json"), "w") as f:
        json.dump(d, f, indent=2)
        f.write("\n")
print(len(S), "scenarios")
