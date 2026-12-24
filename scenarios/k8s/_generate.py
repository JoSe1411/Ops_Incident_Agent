import json, os, sys
OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)

def tpl(container, **fields):  # strategic-merge body for one container of a Deployment
    return {"spec": {"template": {"spec": {"containers": [dict(name=container, **fields)]}}}}
def env(container, **kv):
    return tpl(container, env=[{"name": k, "value": v} for k, v in kv.items()])
def vol(body):
    return {"spec": {"template": {"spec": {"volumes": [body]}}}}
def P(target, body): return {"patch": target, "body": body}
def RUN(*argv): return {"run": list(argv)}
def APPLY(obj): return {"apply": obj}
def OUTAGE(app): return {"outage": app}   # remove the old copy so the fault reaches customers
REG = "us-central1-docker.pkg.dev/google-samples/microservices-demo/"
REDIS_PVC = vol({"name": "redis-data", "emptyDir": None, "persistentVolumeClaim": {"claimName": "redis-cart-data"}})
def pvc(cls, **extra):
    spec = {"accessModes": ["ReadWriteOnce"], "storageClassName": cls, "resources": {"requests": {"storage": "1Gi"}}}
    spec.update(extra)
    return {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "redis-cart-data"}, "spec": spec}
def pv(name, labels=None, node_key="kubernetes.io/hostname", mode="Filesystem"):
    return {"apiVersion": "v1", "kind": "PersistentVolume",
            "metadata": {"name": name, "labels": labels or {}},
            "spec": {"capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"], "volumeMode": mode,
                     "storageClassName": "manual", "local": {"path": "/var/local-redis"},
                     "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                         {"key": node_key, "operator": "In", "values": ["shop-control-plane"]}]}]}}}}
LOCUST = 'locust --host="http://${FRONTEND_ADDR}" --headless -u 10 -r 1'

S = []
def add(id, group, kind, based_on, symptom, brk, cause, proof, fix, cleanup=(), note=None):
    d = dict(id=id, group=group, kind=kind, based_on=based_on, symptom=symptom, steps=brk,
             cause=cause, proof=proof, fix=fix)
    if cleanup: d["cleanup"] = list(cleanup)
    if note: d["note"] = note
    S.append(d)

# ---------------- crash ----------------
add("crash-01", "crash", "plain", ["k40", "k86"],
    "Adding an item to the cart shows an error page for every customer.",
    [P("deployment/cartservice", tpl("server", command=["/app/cartservice --verbose"])), OUTAGE("cartservice")],
    "cartservice's start command is one string, so the runtime looks for a program whose name is the whole string.",
    ["command: [\"/app/cartservice --verbose\"]", "no such file or directory"],
    "Split the command into separate list items, or remove it (kubectl rollout undo).")
add("crash-02", "crash", "silent", ["k71"],
    "Customers report the cart page fails; other pages work.",
    [P("deployment/cartservice", env("server", REDIS_ADDR="redis:6379")), OUTAGE("cartservice")],
    "cartservice is told to reach its database at 'redis', but the Service is named 'redis-cart'.",
    ["REDIS_ADDR=redis:6379", "Service redis-cart"],
    "Set REDIS_ADDR back to redis-cart:6379.",
    note="Untested: whether cartservice crashes or stays up and fails each request.")
add("crash-03", "crash", "plain", ["k19"],
    "The cart page fails for every customer.",
    [P("deployment/redis-cart", tpl("redis", args=["--maxmemory-policy", "fastest"])), OUTAGE("redis-cart")],
    "redis-cart is started with an invalid setting value, so Redis refuses to start.",
    ["--maxmemory-policy fastest", "FATAL CONFIG FILE ERROR"],
    "Remove the bad argument or use a valid value such as allkeys-lru.")
add("crash-04", "crash", "plain", ["k36", "k55"],
    "The cart page fails for every customer after a base image change.",
    [P("deployment/redis-cart", tpl("redis", image="arm64v8/redis:alpine")), OUTAGE("redis-cart")],
    "The redis-cart image was built for a different CPU type (ARM) than the node.",
    ["arm64v8/redis:alpine", "exec format error"],
    "Use the multi-architecture image redis:alpine.",
    note="Assumes an x86 laptop. On an ARM laptop use amd64/redis:alpine; Docker Desktop may emulate it and then nothing breaks.")
add("crash-05", "crash", "silent", ["k21", "k02"],
    "Several customers say the items in their cart vanished about ten minutes ago. No alert fired.",
    [RUN("kubectl", "delete", "pod", "-l", "app=redis-cart")],
    "Carts are stored on an emptyDir volume, which is deleted with the pod; the redis-cart pod was replaced, so all carts were lost.",
    ["emptyDir: {}", "redis-cart pod age is minutes"],
    "Store Redis data on a PersistentVolumeClaim instead of emptyDir.")
add("crash-06", "crash", "silent", ["k74"],
    "The traffic dashboard shows the shop's test traffic dropped to zero.",
    [P("deployment/loadgenerator", tpl("main", command=["sh", "-c", "echo load test ready"])), OUTAGE("loadgenerator")],
    "The container runs a command that finishes successfully; a Deployment restarts anything that exits, so it loops.",
    ["echo load test ready", "Completed", "exit code 0"],
    "Restore the locust command (kubectl rollout undo).")
add("crash-07", "crash", "silent", ["k32"],
    "Test traffic to the shop stopped; the load generator keeps restarting.",
    [P("deployment/loadgenerator", tpl("main", command=["sh", "-c", LOCUST + " &"])), OUTAGE("loadgenerator")],
    "The start command runs locust in the background (&) and returns, so the main process exits at once.",
    ["&", "Completed", "exit code 0"],
    "Run locust in the foreground (remove the trailing &).")
add("crash-08", "crash", "silent", ["k33"],
    "Test traffic to the shop stopped.",
    [P("deployment/loadgenerator", tpl("main", command=["sh", "-c", "echo starting load", LOCUST])), OUTAGE("loadgenerator")],
    "sh -c runs only its first argument as the script; locust is a separate list item and never runs.",
    ["\"sh\", \"-c\", \"echo starting load\"", "starting load"],
    "Join the commands into one script string after -c.")
add("crash-09", "crash", "misleading", ["k65"],
    "The shop home page is down.",
    [P("deployment/frontend", {"spec": {"template": {"spec": {"containers": [
        {"name": "status-page", "image": "busybox:1.36", "command": ["httpd", "-f", "-p", "8080"]}]}}}}),
     OUTAGE("frontend")],
    "A second container in the frontend pod listens on port 8080, the same port as the shop; containers in a pod share one network.",
    ["httpd -f -p 8080", "address already in use"],
    "Move the extra container to another port or remove it.",
    note="Untested: which of the two containers wins the port.")

# ---------------- health ----------------
probe_port = lambda p: tpl("server", readinessProbe={"httpGet": {"port": p}}, livenessProbe={"httpGet": {"port": p}})
add("health-01", "health", "plain", ["k85", "k76"],
    "The shop home page is down for all users.",
    [P("deployment/frontend", probe_port(8081)), OUTAGE("frontend")],
    "The frontend probes check port 8081, but the server listens on 8080, so the pod is never Ready and keeps being restarted.",
    ["port: 8081", "connect: connection refused", "containerPort: 8080"],
    "Point both probes at port 8080.")
add("health-02", "health", "misleading", ["k76"],
    "Customers cannot finish checkout: placing an order fails.",
    [P("deployment/emailservice", env("server", PORT="9000")), OUTAGE("emailservice")],
    "emailservice now listens on port 9000, but its probes and Service use 8080, so it is restarted and checkout cannot send the confirmation.",
    ["PORT=9000", "8080", "Liveness probe failed"],
    "Remove PORT=9000 (or align probes and Service targetPort with it).")
add("health-03", "health", "silent", ["k79"],
    "The shop home page is down; the frontend logs look normal.",
    [P("deployment/frontend", env("server", LISTEN_ADDR="127.0.0.1")), OUTAGE("frontend")],
    "The frontend binds only to 127.0.0.1 inside the pod, so the kubelet's probes and the Service cannot reach it.",
    ["LISTEN_ADDR=127.0.0.1", "starting server on 127.0.0.1:8080", "connection refused"],
    "Remove LISTEN_ADDR so it binds to all addresses.")
add("health-04", "health", "misleading", ["k13"],
    "The shop home page is down for all users.",
    [P("deployment/frontend", tpl("server", readinessProbe={"httpGet": {"host": "localhost"}},
                                    livenessProbe={"httpGet": {"host": "localhost"}})), OUTAGE("frontend")],
    "The probes set host: localhost, so the kubelet calls the node itself instead of the pod.",
    ["host: localhost", "Readiness probe failed"],
    "Remove the host field from both probes.")
add("health-05", "health", "plain", ["k54"],
    "The shop home page is down for all users.",
    [P("deployment/frontend", tpl("server", readinessProbe={"httpGet": {"path": "/healthz"}},
                                    livenessProbe={"httpGet": {"path": "/healthz"}})), OUTAGE("frontend")],
    "The probes call /healthz, a path the frontend does not have (its health path is /_healthz), so they get 404.",
    ["path: /healthz", "statuscode: 404"],
    "Use the path /_healthz.")
redis_exec = lambda cmd: tpl("redis", readinessProbe={"tcpSocket": None, "exec": {"command": cmd}})
add("health-06", "health", "silent", ["k53"],
    "The cart page fails for every customer; the redis-cart pod is Running.",
    [P("deployment/redis-cart", redis_exec(["cat", "/data/ready"])), OUTAGE("redis-cart")],
    "The readiness probe waits for /data/ready, a file nothing creates, so redis-cart is never Ready and gets no traffic.",
    ["cat /data/ready", "No such file or directory", "0/1"],
    "Use a real check, such as the original tcpSocket on 6379 or redis-cli ping.")
add("health-07", "health", "misleading", ["k86"],
    "The cart page fails for every customer.",
    [P("deployment/redis-cart", redis_exec(["redis-cli ping"])), OUTAGE("redis-cart")],
    "The probe command is one string, so Kubernetes looks for a program named 'redis-cli ping'.",
    ["redis-cli ping", "executable file not found"],
    "Split it into [\"redis-cli\", \"ping\"].")
add("health-08", "health", "plain", ["k89"],
    "Ads stopped showing on product pages.",
    [P("deployment/adservice", tpl("server", livenessProbe={"grpc": None,
        "exec": {"command": ["/bin/grpc_health_probe", "-addr=:9555"]}})), OUTAGE("adservice")],
    "The liveness probe runs grpc_health_probe, which is not in the image, so the container is killed again and again.",
    ["/bin/grpc_health_probe", "no such file or directory", "Liveness probe failed"],
    "Use the built-in grpc probe on port 9555.")

# ---------------- looks healthy ----------------
add("healthy-01", "healthy", "silent", ["k06"],
    "Adding to the cart fails, yet every pod is Running and Ready.",
    [P("service/cartservice", {"spec": {"selector": {"app": "cart"}}})],
    "The cartservice Service selects app=cart, but the pods are labelled app=cartservice, so it has no endpoints.",
    ["selector: app=cart", "Endpoints: <none>"],
    "Set the selector back to app=cartservice.")
add("healthy-02", "healthy", "silent", ["k07"],
    "Product pages fail to load, yet all pods are Running and Ready.",
    [P("service/productcatalogservice", {"spec": {"ports": [{"port": 3550, "targetPort": 3551}]}})],
    "The Service sends traffic to port 3551, but the container listens on 3550.",
    ["targetPort: 3551", "containerPort: 3550"],
    "Set targetPort to 3550.")
add("healthy-03", "healthy", "misleading", ["k56"],
    "Placing an order fails; all pods are Running and Ready.",
    [P("deployment/checkoutservice", env("server", PAYMENT_SERVICE_ADDR=":50051"))],
    "The payment address lost its host name (as when a shell replaces $VAR with nothing), so checkout cannot reach paymentservice.",
    ["PAYMENT_SERVICE_ADDR=:50051"],
    "Set PAYMENT_SERVICE_ADDR to paymentservice:50051.")
add("healthy-04", "healthy", "misleading", ["k07"],
    "Placing an order fails; all pods are Running and Ready.",
    [P("service/emailservice", {"spec": {"ports": [{"port": 5000, "targetPort": 5000}]}})],
    "The emailservice Service sends traffic to port 5000, but the container listens on 8080.",
    ["targetPort: 5000", "containerPort: 8080"],
    "Set targetPort back to 8080.")

# ---------------- placement ----------------
add("place-01", "placement", "plain", ["k43", "k59"],
    "The deploy job timed out waiting for the new checkoutservice to start.",
    [P("deployment/checkoutservice", tpl("server", resources={"requests": {"cpu": "64"}, "limits": {"cpu": "64"}}))],
    "The new checkoutservice asks for 64 CPUs; no node has that much free.",
    ["cpu: 64", "Insufficient cpu"],
    "Request a realistic amount (100m).")
add("place-02", "placement", "misleading", ["k35"],
    "The deploy job timed out waiting for the new currencyservice.",
    [P("deployment/currencyservice", tpl("server", resources={"requests": {"cpu": "50M"}, "limits": {"cpu": "50M"}}))],
    "The CPU amount is written 50M (50 million CPUs) instead of 50m (a twentieth of a CPU).",
    ["cpu: 50M", "Insufficient cpu"],
    "Write 50m.")
add("place-03", "placement", "plain", ["k72"],
    "The new paymentservice version never started; the deploy job timed out.",
    [P("deployment/paymentservice", {"spec": {"template": {"spec": {"nodeSelector": {"nodePool": "cluster"}}}}})],
    "The pod asks for nodes with the label nodePool=cluster, and no node has it.",
    ["nodePool: cluster", "didn't match Pod's node affinity/selector"],
    "Remove the nodeSelector or label a node.")
add("place-04", "placement", "misleading", ["k68", "k17"],
    "A config change to shippingservice was deployed an hour ago, but the new version never came up.",
    [RUN("kubectl", "taint", "nodes", "--all", "dedicated=ops:NoSchedule"),
     P("deployment/shippingservice", {"spec": {"template": {"spec": {"tolerations": [
         {"key": "dedicated", "operator": "Equal", "value": "ops", "effect": "NoExecute"}]}}}})],
    "The node has a NoSchedule taint; the pod tolerates the same key but with effect NoExecute, so it does not match.",
    ["dedicated=ops:NoSchedule", "effect: NoExecute", "untolerated taint"],
    "Change the toleration effect to NoSchedule (or remove the taint).",
    cleanup=[RUN("kubectl", "taint", "nodes", "--all", "dedicated-")])
add("place-05", "placement", "plain", ["k45"],
    "A change to redis-cart was deployed but never finished.",
    [P("deployment/redis-cart", REDIS_PVC)],
    "The pod uses the volume claim redis-cart-data, which does not exist.",
    ["claimName: redis-cart-data", "persistentvolumeclaim \"redis-cart-data\" not found"],
    "Create the claim, or go back to the previous volume.")
add("place-06", "placement", "silent", ["k15", "k61"],
    "A change to give redis-cart permanent storage was deployed but never finished.",
    [APPLY({"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": "shop-local"},
            "provisioner": "kubernetes.io/no-provisioner", "volumeBindingMode": "Immediate"}),
     APPLY(pvc("shop-local")), P("deployment/redis-cart", REDIS_PVC)],
    "The storage class cannot create volumes itself (no-provisioner) and no volume was made by hand, so the claim stays Pending.",
    ["provisioner: kubernetes.io/no-provisioner", "Pending"],
    "Use the cluster's default class (standard) or create a matching volume.",
    cleanup=[RUN("kubectl", "delete", "storageclass", "shop-local", "--ignore-not-found")])
add("place-07", "placement", "silent", ["k90", "k25"],
    "A change to give redis-cart permanent storage was deployed but never finished.",
    [APPLY(pv("redis-pv", node_key="kubernets.io/hostname")), APPLY(pvc("manual")), P("deployment/redis-cart", REDIS_PVC)],
    "The volume's node affinity key is misspelled (kubernets.io/hostname), so no node matches it.",
    ["kubernets.io/hostname", "volume node affinity conflict"],
    "Fix the key to kubernetes.io/hostname (volumes are immutable: recreate it).",
    cleanup=[RUN("kubectl", "delete", "pv", "redis-pv", "--ignore-not-found")])
add("place-08", "placement", "silent", ["k08"],
    "A change to give redis-cart permanent storage was deployed but never finished.",
    [APPLY(pv("redis-pv")), APPLY(pvc("manual", selector={"matchLabels": {"tier": "production"}})),
     P("deployment/redis-cart", REDIS_PVC)],
    "The claim selects volumes labelled tier=production, but the only volume has no such label.",
    ["tier: production", "Pending"],
    "Add the label to the volume or remove the selector.",
    cleanup=[RUN("kubectl", "delete", "pv", "redis-pv", "--ignore-not-found")])

# ---------------- image ----------------
add("image-01", "image", "plain", ["k11", "k30"],
    "The release of productcatalogservice never rolled out.",
    [P("deployment/productcatalogservice", tpl("server", image=REG + "productcatalogservice:v0.10.77"))],
    "The image tag v0.10.77 does not exist in the registry.",
    ["v0.10.77", "not found", "ImagePullBackOff"],
    "Use an existing tag (v0.10.7).")
add("image-02", "image", "plain", ["k49"],
    "The release of adservice never rolled out.",
    [P("deployment/adservice", tpl("server", image=REG + "adservice:$(IMAGE_TAG)"))],
    "The text $(IMAGE_TAG) was never replaced, so it is used literally in the image name.",
    ["$(IMAGE_TAG)", "InvalidImageName"],
    "Substitute the tag before applying.")
add("image-03", "image", "plain", ["k75"],
    "The new currencyservice build never started.",
    [P("deployment/currencyservice", tpl("server", image="boutique/currencyservice:dev", imagePullPolicy="Never"))],
    "imagePullPolicy is Never and the image was never loaded onto the node.",
    ["imagePullPolicy: Never", "ErrImageNeverPull"],
    "Load the image into kind (kind load docker-image) or allow pulling.")
add("image-04", "image", "misleading", ["k01"],
    "The new redis-cart build never started, but the image is on the node.",
    [RUN("docker", "pull", "redis:alpine"), RUN("docker", "tag", "redis:alpine", "boutique/redis:local"),
     RUN("kind", "load", "docker-image", "boutique/redis:local", "--name", "shop"),
     P("deployment/redis-cart", tpl("redis", image="boutique/redis:local", imagePullPolicy="Always"))],
    "The image exists only on the node, but imagePullPolicy: Always forces a pull from Docker Hub, where it does not exist.",
    ["imagePullPolicy: Always", "boutique/redis:local", "pull access denied"],
    "Set imagePullPolicy to IfNotPresent (or Never).")

# ---------------- storage ----------------
add("storage-01", "storage", "plain", ["k48"],
    "The new frontend version is stuck starting.",
    [RUN("kubectl", "create", "configmap", "frontend-banner", "-n", "default", "--from-literal=text=Sale"),
     P("deployment/frontend", {"spec": {"template": {"spec": {
         "volumes": [{"name": "banner", "configMap": {"name": "frontend-banner"}}],
         "containers": [{"name": "server", "volumeMounts": [{"name": "banner", "mountPath": "/etc/banner"}]}]}}}})],
    "The ConfigMap frontend-banner is in the default namespace; the pod runs in boutique, so it cannot be found.",
    ["configmap \"frontend-banner\" not found", "namespace default"],
    "Create the ConfigMap in the boutique namespace.",
    cleanup=[RUN("kubectl", "delete", "configmap", "frontend-banner", "-n", "default", "--ignore-not-found")])
add("storage-02", "storage", "plain", ["k88", "k28"],
    "The cart page fails for every customer.",
    [P("deployment/redis-cart", vol({"name": "redis-data", "emptyDir": None,
        "hostPath": {"path": "/mnt/boutique/redis", "type": "Directory"}})), OUTAGE("redis-cart")],
    "The hostPath folder /mnt/boutique/redis does not exist on the node.",
    ["/mnt/boutique/redis", "hostPath type check failed"],
    "Create the folder on the node, use type DirectoryOrCreate, or use a volume claim.")
add("storage-03", "storage", "plain", ["k64"],
    "The new emailservice version is stuck starting.",
    [RUN("kubectl", "create", "secret", "generic", "smtp-credentials", "-n", "default", "--from-literal=user=shop"),
     P("deployment/emailservice", {"spec": {"template": {"spec": {
         "volumes": [{"name": "smtp", "secret": {"secretName": "smtp-credentials"}}],
         "containers": [{"name": "server", "volumeMounts": [{"name": "smtp", "mountPath": "/etc/smtp"}]}]}}}})],
    "The secret smtp-credentials was made in the default namespace; the pod runs in boutique.",
    ["secret \"smtp-credentials\" not found"],
    "Create the secret in the boutique namespace.",
    cleanup=[RUN("kubectl", "delete", "secret", "smtp-credentials", "-n", "default", "--ignore-not-found")])
add("storage-04", "storage", "silent", ["k84"],
    "A change to give redis-cart permanent storage was deployed but never finished.",
    [APPLY(pv("redis-pv")), APPLY(pvc("manual", volumeMode="Block")), P("deployment/redis-cart", REDIS_PVC)],
    "The claim asks for a raw block device and the only volume is a filesystem, so they never bind.",
    ["volumeMode: Block", "volumeMode: Filesystem", "Pending"],
    "Use volumeMode Filesystem in the claim.",
    cleanup=[RUN("kubectl", "delete", "pv", "redis-pv", "--ignore-not-found")])

for s in S:
    with open(os.path.join(OUT, s["id"] + ".json"), "w") as f:
        json.dump(s, f, indent=2); f.write("\n")
from collections import Counter
print(len(S), Counter(s["group"] for s in S), Counter(s["kind"] for s in S))
