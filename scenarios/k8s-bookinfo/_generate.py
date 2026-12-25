"""Rebuilds the Bookinfo scenario files: python scenarios/k8s-bookinfo/_generate.py scenarios/k8s-bookinfo

Bookinfo is the second app (K4, MASTER_PLAN §19.10). The agent was never changed for it: these files only
break it. Each fault is a kind seen in the real cases (`based_on`), written fresh for this app.
"""
import json, os, sys
OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)

def tpl(container, **fields):  # strategic-merge body for one container of a Deployment
    return {"spec": {"template": {"spec": {"containers": [dict(name=container, **fields)]}}}}
def P(target, body): return {"patch": target, "body": body}
def OUTAGE(app): return {"outage": app}   # remove the old copy so the fault reaches customers
def PAGE(text): return {"page": "productpage:9080/productpage", "has": text}  # what a customer sees
def KUBECTL(*argv, has): return {"kubectl": list(argv), "has": has}
NO_DETAILS = PAGE("Sorry, product details are currently unavailable")
NO_REVIEWS = PAGE("Sorry, product reviews are currently unavailable")
NO_RATINGS = PAGE("Ratings service is currently unavailable")
PAGE_DOWN = PAGE("no endpoints available")

S = []
def add(id, kind, based_on, symptom, brk, shows, cause, proof, fix, note=None):
    d = dict(id=id, group="bookinfo", kind=kind, based_on=based_on, symptom=symptom, steps=brk,
             shows=shows, cause=cause, proof=proof, fix=fix)
    if note: d["note"] = note
    S.append(d)

add("bi-crash-01", "plain", ["k40"],
    "The book page says product details are unavailable, for every book.",
    [P("deployment/details-v1", tpl("details", resources={"limits": {"memory": "10Mi"}})), OUTAGE("details")],
    [NO_DETAILS],
    "The details container may use only 10Mi of memory, so it is killed as soon as it starts (OOMKilled).",
    ["OOMKilled", "memory: 10Mi"],
    "Raise or remove the memory limit on details-v1 (for example 128Mi).",
    note="If Ruby fits in 10Mi the pod stays up; the fault check would then fail.")

add("bi-image-01", "plain", ["k11", "k30"],
    "Reviews show, but where the stars should be, they say the ratings service is unavailable.",
    [P("deployment/ratings-v1", tpl("ratings", image="docker.io/istio/examples-bookinfo-ratings-v1:1.20.20")),
     OUTAGE("ratings")],
    [NO_RATINGS, KUBECTL("get", "pods", has="ImagePull")],
    "The ratings image tag 1.20.20 does not exist, so the new ratings pod can never start.",
    ["examples-bookinfo-ratings-v1:1.20.20", "ImagePull"],
    "Set the ratings image back to a tag that exists (1.20.2).")

add("bi-svc-01", "misleading", ["k06"],
    "The book page says product reviews are unavailable. All pods are Running.",
    [P("service/reviews", {"spec": {"selector": {"version": "v4"}}})],
    [NO_REVIEWS],
    "The reviews Service now also selects version=v4, and no pod has that label, so it has no endpoints.",
    ["version: v4"],
    "Remove version from the reviews Service selector, so it selects app=reviews again.")

add("bi-port-01", "misleading", ["k07"],
    "Every review that should show stars says the ratings service is unavailable. All pods are Running and Ready.",
    [P("service/ratings", {"spec": {"ports": [{"port": 9080, "targetPort": 9090}]}})],
    [NO_RATINGS],
    "The ratings Service sends traffic to port 9090, but the container listens on 9080.",
    ["targetPort: 9090", "9080"],
    "Set the ratings Service targetPort back to 9080.")

add("bi-probe-01", "plain", ["k85", "k76"],
    "The book store's product page is down for everyone.",
    [P("deployment/productpage-v1", tpl("productpage", readinessProbe={
        "httpGet": {"path": "/health", "port": 8080}, "periodSeconds": 5})), OUTAGE("productpage")],
    [PAGE_DOWN],
    "The productpage readiness probe calls port 8080, but the app listens on 9080, so the pod is never Ready.",
    ["Readiness probe failed", "8080"],
    "Point the readiness probe at port 9080.")

add("bi-env-01", "misleading", ["k56"],
    "Reviews still load, but every review that should have stars now says ratings are unavailable.",
    [P(f"deployment/reviews-{v}", tpl("reviews", env=[{"name": "SERVICES_DOMAIN", "value": "svc.cluster.local"}]))
     for v in ("v2", "v3")],
    [NO_RATINGS],
    "SERVICES_DOMAIN=svc.cluster.local makes reviews call ratings.svc.cluster.local, a name that does not "
    "exist (the namespace part is missing).",
    ["SERVICES_DOMAIN", "svc.cluster.local"],
    "Remove SERVICES_DOMAIN from reviews-v2 and reviews-v3, or set it to bookinfo.svc.cluster.local.")

add("bi-place-01", "plain", ["k43", "k59"],
    "Product details vanished from the book page, for every book.",
    [P("deployment/details-v1", tpl("details", resources={"requests": {"cpu": "50"}})), OUTAGE("details")],
    [NO_DETAILS, KUBECTL("get", "pods", has="Pending")],
    "details-v1 asks for 50 CPUs; no node has that much, so the pod stays Pending.",
    ["Insufficient cpu"],
    "Lower the CPU request on details-v1 (for example 100m).")

add("bi-config-01", "plain", ["k48", "k45"],
    "The book store's product page is down for everyone after a settings change.",
    [P("deployment/productpage-v1", {"spec": {"template": {"spec": {
        "volumes": [{"name": "settings", "configMap": {"name": "productpage-settings"}}],
        "containers": [{"name": "productpage",
                        "volumeMounts": [{"name": "settings", "mountPath": "/etc/productpage"}]}]}}}}),
     OUTAGE("productpage")],
    [PAGE_DOWN, KUBECTL("get", "pods", has="ContainerCreating")],
    "The productpage pod mounts the ConfigMap productpage-settings, which does not exist, so it never starts.",
    ['configmap "productpage-settings" not found'],
    "Create the ConfigMap productpage-settings, or remove the settings volume from productpage-v1.")

add("bi-probe-02", "misleading", ["k76", "k89"],
    "Book details come and go: they show on one refresh and are missing on the next.",
    [P("deployment/details-v1", tpl("details", livenessProbe={
        "tcpSocket": {"port": 9090}, "initialDelaySeconds": 5, "periodSeconds": 5, "failureThreshold": 2}))],
    [KUBECTL("get", "events", has="Liveness probe failed")],
    "The details liveness probe checks port 9090, but the app listens on 9080, so it is killed every few seconds.",
    ["Liveness probe failed", "9090"],
    "Point the liveness probe at port 9080.")

add("bi-design-01", "no-fault", [],
    "Customers see different things on the same book page: some see no stars, some black stars, some red stars.",
    [], [],
    "Nothing is broken: three versions of reviews (v1 no stars, v2 black, v3 red) sit behind one Service, "
    "which spreads requests across all of them.",
    ["reviews-v1", "reviews-v2", "reviews-v3"],
    "No fix is needed. To show one look, send traffic to one version (for example scale the others to 0).",
    note="Tests that the agent does not invent a fault.")

for d in S:
    with open(os.path.join(OUT, d["id"] + ".json"), "w") as f:
        json.dump(d, f, indent=2)
        f.write("\n")
print(len(S), "scenarios")
