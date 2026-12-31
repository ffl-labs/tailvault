# Helm chart (experimental)

> **Experimental.** The chart renders and passes `helm lint` and `helm template` (checks below). It
> has **not** been run on a real cluster. Use it as a starting point and report problems.

One Deployment (1 replica, `Recreate`) running the vault as an embedded tailnet node (tsnet), a
PVC for the database and node state, and an optional first-boot init Job and backup container.
No Service and no Ingress: the vault is reachable over the tailnet only. keyd runs **outside**
the cluster (a systemd host with a TPM, or `deploy/compose/compose.keyd.yaml`); the chart takes its
URL in `keyd.url`.

## Install

```sh
# 1. Tailnet policy for your tags: `tailvault policy generate`, see docs/tailnet-policy.md.
# 2. A tagged, preauthorized, non-ephemeral auth key as a Secret (first join only):
kubectl create namespace tailvault
kubectl -n tailvault create secret generic tailvault-ts-authkey --from-file=authkey=./ts-authkey.txt
# 3. Values: image (digest!), operators, keyd.url, tag names, ports.
cp deploy/helm/tailvault/values.yaml my-values.yaml && $EDITOR my-values.yaml
# 4. First boot: init Job with the Deployment held at 0 replicas (keyd must be up).
helm install tailvault deploy/helm/tailvault -n tailvault -f my-values.yaml --set replicas=0 --set initJob.enabled=true
kubectl -n tailvault wait --for=condition=complete job/tailvault-init --timeout=180s
kubectl -n tailvault logs job/tailvault-init        # the recovery kit: store it OFFLINE, shown once
kubectl -n tailvault delete job/tailvault-init      # its log holds the kit
# 5. Run it.
helm upgrade tailvault deploy/helm/tailvault -n tailvault -f my-values.yaml
```

After the node appears in the admin console, set `tsnet.mountAuthKey: false` and delete the Secret.

## Values

| Value | Meaning |
|---|---|
| `image.repository`, `image.tag`, `image.digest` | the image to run. Use the signed release image `ghcr.io/ffl-labs/tailvault` with `tag: "X.Y.Z"` (no `v`) and the `digest` you verified ([docs/VERIFYING.md](../../docs/VERIFYING.md#4-verify-the-container-image)), or an image you built (digest preferred) |
| `tags.server`, `tags.keyd`, `capPrefix` | tailnet tag and capability names (defaults `tag:tailvault`, `tag:tailvault-keyd`, `tailvault.local/cap`) |
| `ports.https`, `ports.broker` | listen ports (`8443`, `8080`; broker `off` or `0` disables it) |
| `operators` | tailnet logins allowed into the console |
| `tsnet.hostname`, `tsnet.controlURL`, `tsnet.ephemeral` | node name, Headscale URL, ephemeral node |
| `tsnet.authKeySecret.{name,key}`, `tsnet.mountAuthKey` | reference to the Secret holding the auth key (never created by the chart) |
| `keyd.url`, `keyd.pin` | where keyd is, optional SPKI pin for an https keyd |
| `persistence.*` | PVC size, storage class, or an `existingClaim` |
| `backup.*` | optional backup container: `target`, `interval`, `credentialsSecret`, see below |

## Backups

`backup.enabled=true` adds a `tailvault backup` container. It needs tailscaled **on the cluster
nodes**: the job verifies keyd through that node's LocalAPI socket (a hostPath mount), and the
pod's traffic to `100.64.0.0/10` leaves through the node. The embedded node cannot serve it. Set
`keyd.url` to keyd's tailnet **IPv4** in that case: the backup container resolves names with the
cluster DNS, not MagicDNS. If your nodes do not run
tailscaled, leave it off and use an offline backup or the compose sidecar variant
([operator guide §10](../../docs/guide/operator.md), `dir` and S3 targets). S3/restic credentials come from an existing Secret
(`backup.credentialsSecret`), not from values.

## Checks that were run

```sh
helm lint deploy/helm/tailvault
helm template tailvault deploy/helm/tailvault --kube-version 1.29.0
helm template tailvault deploy/helm/tailvault --kube-version 1.29.0 --set initJob.enabled=true --set replicas=0
helm template tailvault deploy/helm/tailvault --kube-version 1.29.0 --set backup.enabled=true --set backup.target=s3://bucket/prefix
```

Result with Helm 3.16: `helm lint` reports 0 failures (one INFO: no chart icon), and all four renders
succeed (without a cluster, `helm template` needs `--kube-version` to satisfy `kubeVersion`).
(`kubectl apply --dry-run=client` on the output is a further check.) What was not checked: scheduling,
pod security admission on your cluster, the hostPath socket, and a live tailnet join.
