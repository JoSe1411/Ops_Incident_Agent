# Kubernetes break scenarios (Online Boutique on kind)

Each JSON file breaks Google's Online Boutique demo shop (Apache 2.0,
github.com/GoogleCloudPlatform/microservices-demo, commit 10186d6) in one way
copied from a real Stack Overflow case (`based_on` = case ids in data/k8s).
All 37 have been run on the real cluster (2026-12-22), and each causes the problem its file describes. `image-04` first failed in its own setup; it now renames an image already on the node.

What has been checked: every patch applies to the shop file `online-boutique.yaml`
with `kubectl patch --local`. That shows the names match, not that the fault appears.

## Setup and running (laptop, needs Docker, kind and kubectl)
    uv run ops-agent k8s-setup                      # cluster, shop and read-only account
    uv run ops-agent k8s-run crash-01 --break-only  # break it and show the state, no agent
    uv run ops-agent k8s-run crash-01               # break it and let the agent investigate
    uv run ops-agent k8s-run crash-01 --baseline    # also ask the model once, without tools

Results go to `data/eval/k8s/<time>/<id>.json` with `grade: null`; a person fills in the grade.

## Fields
- `symptom`: the only thing the agent is told.
- `steps`: how to break it. `patch` = `kubectl -n boutique patch <target> --type=strategic -p <body>`;
  `apply` = `kubectl -n boutique apply -f -` with the object; `run` = command as given;
  `outage` = delete the app's ReplicaSets so the old healthy copy goes away
  (otherwise Kubernetes keeps the old copy running and the fault shows only as a stuck deploy).
- `cause`, `proof`: the answer key (proof = signals a correct report should cite).
- `fix`: the reference fix. `cleanup`: cluster-wide leftovers to remove.
- `note`: known uncertainty.

## Reset between scenarios
`k8s-run` does this itself: delete and recreate the namespace, re-apply the shop, run `cleanup`.

## Coverage of the 90 real cases
- Scenario written (37 files): k01 k02 k06 k07 k08 k11 k13 k15 k17 k19 k21 k25 k28 k30 k32 k33
  k35 k36 k40 k43 k45 k48 k49 k53 k54 k55 k56 k59 k61 k64 k65 k68 k71 k72 k74 k75 k76 k79 k84
  k85 k86 k88 k89 k90.
- Possible with one extra install (local registry, ingress controller, metrics-server,
  second node, NFS server, cert-manager, Istio): k03 k04 k05 k09 k10 k16 k20 k22 k26 k27
  k29 k31 k37 k38 k39 k42 k44 k47 k51 k58 k60 k62 k63 k67 k73 k77 k81 k82 k87.
- Not reproducible here (cloud, Windows/host or one specific app): k12 k14 k18 k23 k24 k34
  k41 k46 k50 k52 k57 k66 k69 k70 k78 k80 k83.

`_generate.py` rebuilds the JSON files.
