# RustyGet Helm chart

Runs RustyGet on Kubernetes: one pod (the daemon with its web UI and JSON-RPC API
on port 6789), a Service, two volumes and, optionally, an Ingress or a Gateway API
HTTPRoute. The chart holds no site details; keep host names, storage and secrets in
your own values file.

```mermaid
flowchart LR
  user([Browser / Sonarr / Radarr]) --> route[Ingress or HTTPRoute]
  route --> svc[Service :6789]
  svc --> pod[RustyGet pod]
  secret1[(Secret: login)] -. env .-> pod
  secret2[(Secret: news servers)] -. init container .-> conf
  pod --- conf[(config volume<br/>rustyget.conf, queue)]
  pod --- dl[(downloads volume<br/>MainDir)]
  pod --> nntp[(Usenet providers)]
```

## Image

There is no published image. Build one from `docker/Dockerfile` and push it to a
registry you control:

```bash
# Some Cargo git dependencies may be private: pass a token as a BuildKit secret.
GITHUB_TOKEN=$(gh auth token) docker buildx build \
  --secret id=github_token,env=GITHUB_TOKEN \
  -f docker/Dockerfile -t registry.example.com/rustyget:27.0 --push .
```

## Install

```bash
kubectl create namespace rustyget
kubectl -n rustyget create secret generic rustyget-auth \
  --from-literal=username=admin --from-literal=password='choose-one'
kubectl -n rustyget create secret generic rustyget-servers \
  --from-file=servers.conf=./servers.conf   # ServerN.* lines, see below
helm install rustyget deploy/helm/rustyget -n rustyget -f my-values.yaml
```

`servers.conf` uses the same lines as `rustyget.conf`:

```ini
Server1.Active=yes
Server1.Name=provider-a
Server1.Host=news.example.com
Server1.Port=563
Server1.Encryption=yes
Server1.Username=user
Server1.Password=secret
Server1.Connections=20
Server1.Level=0
```

On every start an init container removes all `Server*` lines from
`rustyget.conf` and appends this block, so server changes go through the Secret
(edit it, then `kubectl rollout restart deploy/rustyget`). Without a servers
Secret, add servers in the web UI as usual.

## Values

| Value | Default | Meaning |
|---|---|---|
| `image.repository`, `image.tag` | `rustyget`, appVersion | Image to run |
| `puid`, `pgid` | `1000` | User and group the daemon runs as; files in the downloads volume get these ids |
| `auth.existingSecret` | empty | Secret with `username` and `password` for the web UI and RPC |
| `servers.existingSecret` | empty | Secret with a `servers.conf` key (`ServerN.*` lines) |
| `options` | `{}` | `Name: value` pairs passed as `-o Name=value`; they override the config file |
| `persistence.config.*` | 2Gi, default class | Volume for `/config` (config file; put the queue here with `options.QueueDir`) |
| `persistence.downloads.mountPath` | `/downloads` | Where the downloads volume is mounted; set `MainDir` to match when you change it |
| `persistence.downloads.existingClaim` | empty | Use your own claim for `/downloads` (MainDir) |
| `persistence.downloads.nfs.server`, `.path` | empty | Create a static NFS PersistentVolume and claim for `/downloads` |
| `persistence.downloads.storageClass`, `.size` | default, 500Gi | Dynamic claim when neither of the above is set |
| `hostPort` | none | Also publish port 6789 on the node's address at this port |
| `extraVolumes`, `extraVolumeMounts` | empty | More volumes for the rustyget container (for example a separate completed folder) |
| `ingress.*` | disabled | Standard Ingress |
| `httpRoute.*` | disabled | Gateway API HTTPRoute, with an optional http to https redirect route |
| `nodeSelector`, `affinity`, `tolerations`, `resources` | empty | Scheduling and limits |

Volumes the chart creates are annotated `helm.sh/resource-policy: keep`, so
`helm uninstall` leaves your config and downloads in place.

The pod uses `strategy: Recreate`: RustyGet keeps a lock file and its queue on
disk, so two pods must never run against the same volumes.

## Notes

- The image's config sets `MainDir=/downloads`; `DestDir`, `InterDir`, the NZB
  drop folder and the log file live below it. On network storage, moving the
  queue to the config volume (`options.QueueDir: /config/queue`) avoids many
  small synced writes over the network.
- Keep the total `ServerN.Connections` per account within what your provider
  allows across every client that uses that account.
- The web UI asks for a login on every path, so the probes only check that port
  6789 accepts connections.
