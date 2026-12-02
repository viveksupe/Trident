# trident — Open WebUI's Open Terminal, running as Agent Substrate actors

`trident` is a middleware server that takes Open WebUI's
[Open Terminal](https://github.com/open-webui/open-terminal) integration and
runs it on [Agent Substrate](https://github.com/agent-substrate/substrate):
instead of a bare-metal Open Terminal install, **each Open WebUI chat gets its
own substrate actor** — a gVisor-sandboxed, snapshot-suspendable micro-VM
holding the real Open Terminal server, the coding-agent CLIs, and the chat's
workspace.

```
Open WebUI ──Open Terminal protocol (HTTP+WS)──▷ trident
   Authorization: Bearer <key>      │  auth, chat→actor map (sqlite)
     X-User-Id / X-Session-Id       │  /api/config served locally; /templates → 404
                                    │  everything else: pass-through proxy
   gRPC ateapi ──actor create/resume/suspend/delete + egress policies
   CONNECT to atenet-router:8444 ──▷ Actor (gVisor, MEMORY snapshot)
                                      └ open-terminal :8000 + claude/codex CLIs
```

## How it works

- The data path never re-implements the protocol. Each actor runs the **real**
  `open-terminal` server (built into `images/actor`), so Open WebUI's agent
  discovery (`GET /agents`), agent turns (`POST /agents/{provider}/sessions` +
  the agent WS), terminal panel, file browser, git, and notebooks are proxied
  byte-for-byte.
- Trident satisfies the contract-critical endpoints itself: a public
  `GET /api/config` features map (no actor wake), a 404 (with JSON `detail`) on
  `GET /api/v1/terminals/templates` to stay in plain-terminal mode, and
  Bearer-key auth mirroring open-terminal's error body.
- Actors are named deterministically from `(X-User-Id, X-Session-Id)` —
  `ot-u<hash>-c<hash>` — and created on demand from the ActorTemplate with a
  per-actor egress policy (`tls_passthrough` for LLM APIs and package
  registries; deny-by-default otherwise).
- Lifecycle is trident-s job (substrate never auto-suspends): an idle ticker
  suspends actors after `TRI_IDLE_TTL` (default 10m) once no request or spliced
  WebSocket is live, and deletes them past `TRI_MAX_AGE`. MEMORY-fidelity
  snapshots preserve the agent process, so a resumed chat continues
  mid-conversation.
- The data plane always goes through atenet-router's **CONNECT tunnels
  (port 8444)**, whose route timeout is 0 — long agent WebSockets and file
  streams never hit envoy's 5-minute HTTP cap on the :443 ingress path.

## Deployment (in-cluster: trident as the shim/gateway)

The **primary** deployment runs trident in the cluster, as the Open WebUI ↔
substrate gateway: Deployment + both Services in `manifest/trident/`
(`trident` :80→8080 is what Open WebUI points at; `trident-callback` :8443
is what actors reach for egress callbacks), RBAC + Secret in
`manifest/trident/sa-rbac.yaml` — all rendered with envsubst from
`manifest/values.sh`:

```bash
# 0. Prerequisites: a substrate cluster + kubectl context (KUBECONFIG), and
#    the image refs from "Repositories" (OCI_REPO, WORKER_IMAGE).
cp manifest/values.sh.example manifest/values.sh   # edit the image refs
scripts/deploy.sh        # --rotate rolls all three secrets (maintenance only)
```

`scripts/deploy.sh` fails fast if `KUBECONFIG`, `envsubst` or `kubectl` is
missing (before the image build), then: actor image build/push (skip with a
digest-pinned `ACTOR_IMAGE`) → WorkerPool → **`bin/trident` built on
demand** (`scripts/build-trident.sh`) + ActorTemplate bootstrap → RBAC +
shim Secret → Deployment + Services. Any secret left unset in `values.sh`
is generated **once** and persisted back into the file, so redeploys keep
the same keys; `--rotate` deliberately rolls all three (loud: breaks
Open WebUI's saved key and cold-boots chat actors).

### Istio ambient gateway (learned from a live ambient deployment)

Set `TRI_AMBIENT=1` to put the shim namespace in the **Istio ambient mesh**:
the facade gets captured by the ztunnel sidecarless mesh while its worker
pods (gVisor sandbox hosts) explicitly stay out — `manifest/workers/
workerpool.yaml.tmpl` pins `istio.io/dataplane-mode: "none"` on worker pods
(captured workers break actor tunnels and pod-identity flows, so the label
is safe to set even in non-ambient clusters, where nothing reads it).

### Shared-gateway exposure under a path prefix

Set `TRI_GATEWAY_NAME` (+ `TRI_GATEWAY_NAMESPACE`, `TRI_EXTERNAL_PREFIX`)
and deploy.sh applies `manifest/trident/httproute.yaml`: a Gateway API
HTTPRoute that (1) strips the external path prefix via `URLRewrite` so the
facade keeps its unprefixed routes, and (2) forwards
`X-Forwarded-Prefix: /<TRI_EXTERNAL_PREFIX>` so the approval consoles
(`/_trident/console/*`) re-root their links and `api()` endpoints under the
external path. Without prefix: leave `TRI_GATEWAY_NAME` empty and point
Open WebUI at the `trident` Service (or an ingress/NodePort of it).

**The repo no longer tracks a prebuilt `trident` binary** — build from
source:

```bash
scripts/build-trident.sh                        # -> bin/trident (static, CGO_ENABLED=0)
CGO_ENABLED=0 go build -o trident ./cmd/trident  # root file, for images/trident/Dockerfile
```

Smoke-render every manifest (no cluster needed; suitable as a CI step):

```bash
scripts/render-manifest.sh
```

`TRI_BACKEND=substrate` is the primary path (the Deployment pins it).
`TRI_BACKEND=docker` remains the documented dev/demo fallback below.

### Development: kind + out-of-cluster shim

```bash
# 0. A substrate cluster (the repo's quickstart on kind):
#    hack/create-kind-cluster.sh; ATE_INSTALL_KIND=true go run ./cmd/ate-setup deploy ate-system ...
# 1. Build the actor image and print its pinned digest:
OCI_REPO=ghcr.io/you/ot-actor scripts/build-actor-image.sh
# 2. Full deploy (WorkerPool, bootstrap, RBAC, Deployment) against it:
cp manifest/values.sh.example manifest/values.sh  # edit values
scripts/deploy.sh            # KUBECONFIG=<kind config>
# ...or run the shim on the host against the cluster:
TRI_BACKEND=substrate TRI_API_KEY=... TRI_ACTOR_API_KEY=... \
TRI_LISTEN_ADDR=127.0.0.1:8080 bin/trident serve
```

### Fallback: docker demo mode (no cluster, M0 path)

For development **without a cluster**:

```bash
docker buildx build -t ot-actor:dev images/actor
TRI_API_KEY=test-key TRI_ACTOR_API_KEY=test-actor-key \
TRI_BACKEND=docker TRI_DOCKER_IMAGE=ot-actor:dev \
TRI_LISTEN_ADDR=127.0.0.1:8080 bin/trident serve
```

## Open WebUI setup

Admin Settings → Integrations → Open Terminal:

- **URL**: trident-s URL (`http://...` as reachable from Open WebUI — a NodePort,
  ingress, or `kubectl port-forward svc/trident 8080:80`)
- **API key**: the value of `TRI_API_KEY`

Open WebUI probes `GET /api/v1/terminals/templates` (answered 404), reads the
features map, and shows the terminal in chat. Discovered agent models appear as
`claude-code/<model>`, `codex/<model>`; agent runs stream with tool approvals,
Stop (`DELETE` the session) and continuation (resume from the chat's snapshot).

## Configuration (env; flags override where noted)

| Var | Default | Meaning |
|---|---|---|
| `TRI_API_KEY` | (required) | front-side Bearer key Open WebUI presents |
| `TRI_ACTOR_API_KEY` | (required; must differ from `TRI_API_KEY`) | actor-side key, baked into the ActorTemplate as `OPEN_TERMINAL_API_KEY`; the facade translates Authorization headers and the first WS auth frame. Startup fails unless the two keys differ — an equal key would put the front-side credential in every sandbox |
| `TRI_CONSOLE_TOKEN` | (required with egress flow) | human-only console token (≠ `TRI_API_KEY`); manages the approval UI. Never embedded in console pages — save it once in the browser's token widget (🔑, top-right) |
| `TRI_BACKEND` | `substrate` | `substrate` or `docker` (dev) |
| `TRI_STATE_DB` | `sessionmap.db` | sqlite chat→actor map + egress bookkeeping |
| `TRI_LISTEN_ADDR` | `127.0.0.1:8080` | facade address |
| `TRI_ATESPACE` | `ots-webui` | atespace for chat actors |
| `TRI_TEMPLATE_REF` | `ots-webui/open-terminal` | `"<atespace>/<name>"` ActorTemplate |
| `TRI_ACTOR_PREFIX` | `ot-` | actor-name prefix (reconcile + cleanup scope) |
| `TRI_ACTOR_PORT` | `8000` | the open-terminal port inside the actor |
| `TRI_IDLE_TTL` | `10m` | idle → suspend (snapshot, pod freed) |
| `TRI_DELETE_IDLE_TTL` | `48h` | idle → full purge (frees the durable volume) |
| `TRI_MAX_AGE` | `168h` | hard cap from creation |
| `TRI_MAX_ACTORS` | `256` | cap on simultaneously live actors (ready, suspended-not-deleted and mid-create); a create past it → `429 actor capacity reached`. `0` = unlimited |
| `TRI_MAX_ACTORS_PER_USER` | `32` | same cap per `X-User-Id`: one user's header-pair flood cannot block other users (global cap still applies). `0` = unlimited |
| `TRI_SUSPEND_DURABILITY` | `async` | `async` (fast, node-local then background upload) or `sync` |
| `TRI_EGRESS_HOSTS` | anthropic/openai/pypi/npm… | per-actor tls-passthrough allowlist |
| `TRI_FEATURES_JSON` | core on, browser/desktop off | the `/api/config` features map |
| `TRI_DOCKER_IMAGE` | — | required for `TRI_BACKEND=docker` |
| `TRI_DOCKER_ENV` | — | extra `K=V` env for docker-mode actors |
| `TRI_API_SERVICE`, `TRI_CLIENT_SA`, `TRI_ROUTE_NAMESPACE`, `TRI_ROUTE_SA` | api / ate-client / ate-system / atenet-client | substrate connection details |
| `ATE_NAMESPACE`, `TRI_API_TOKEN_FILE`, `KUBECONFIG` | ate-system / — / — | ateapi namespace, token file, out-of-cluster kubeconfig |
| `TRI_LOG_LEVEL` | info | `debug` for request logging |
| `TRI_TLS_LISTEN_ADDR` | `:8443` | egress-callback TLS listener |
| `TRI_EGRESS_CALLBACK` | — | in-cluster callback Service:port (enables the approval flow) |
| `TRI_EGRESS_OBSERVER` / `..._POD_SELECTOR` | `true` / `app=atenet-egress` | gateway-deny-log observer |
| `TRI_CPU_MILLICORES` / `TRI_MEMORY_BYTES` | 500 / 768 Mi | per-chat actor sizing (substrate guidance: a 4 CPU / 8 GiB worker then holds 6-8 concurrent chats; keep workers comfortably above the restore margin) |

The complete, current reference lives in **`scripts/trident.env.example`** (usable
with `--env-file`). Pre-rename `OTS_*` variables still work as fallbacks where
`TRI_*` names are unset. The deployed instance's env can be kept in a file such
as `/home/vsupe/.ot-trident.env` (docker `--env-file`-compatible).

Substrate layout: ActorTemplate → embedded in
`internal/backend/substrate` (bootstrapped by `bin/trident bootstrap`),
`manifest/workers/workerpool.yaml.tmpl` → WorkerPool CRD,
`manifest/trident/` → Deployment + Services + RBAC + Secret, all
values-driven from `manifest/values.sh`.

## Caveats (known, deliberate)

- **Keys (security model):** the actor key must be distinct from the front
  key — enforced unconditionally at startup, with or without the egress
  flow, on both backends. Agents hold the front key (it doubles as
  `OPEN_TERMINAL_API_KEY` in the sandbox) and can reach the shim's TLS
  callback listener, so the facade translates credentials outbound:
  Authorization headers are rewritten, and terminal/agent WebSocket auth
  frames get the actor key spliced in on their first frame. The callback
  listener serves ONLY the `/_tri/egress/*` endpoints — never the console or
  the `/` proxy. The console token is never embedded in any page.
- **Upgrades:** actor images are digest-pinned; a new template cold-boots every
  chat actor and drops in-memory agent sessions (files persist in the durable
  `/home/user` volume). Deploy in a maintenance window.
- **Worker loss** (node gone, worker OOM) drops in-memory agent sessions; Open
  WebUI surfaces its reconnect flow and the turn can be retried.
- **Unsaved chats** (no `X-Session-Id`) share the user's per-user "adhoc"
  actor; chats get their own actor on first save (Open WebUI saves on first
  message by default, so this rarely matters).
- **gVisor** compatibility of the agent toolchain (setcap python copy, `sudo`,
  `/proc` port detection) is the top validation item against a real substrate
  install; `TRI_BACKEND=docker` stays available as a fallback/demo mode.
- Browser/desktop features are feature-flagged off in v1; the flags are how
  you'd re-enable them after validating Chromium/XFCE under the sandbox.

## Repository map

```
cmd/trident/            serve | bootstrap | version
.github/workflows/      ci: gofmt (repo-wide) / vet / build / test -race
internal/facade/        frontend: auth, /api/config, /templates 404, per-actor reverse proxy
internal/pool/          chat→actor map, singleflight, idle/max-age ticker, WS refcounts
internal/backend/       Backend interface
internal/backend/substrate/   ate gRPC client, podidentity certs, CONNECT dialer, lifecycle
internal/backend/fakedocker/  local docker dev backend
internal/sessionmap/    sqlite persistence
internal/model/         RouteKey identity + actor naming
third_party/ateapi/     generated ateapi gRPC stubs (copied from substrate, Apache-2.0)
third_party/_reference-sources/  build-ignored copies the adapted code is drawn from
images/actor/           open-terminal + agent CLIs actor image
images/trident/         shim image (COPYs the locally built binary — not tracked)
manifest/               deploy templates (worker pool, shim Deployment/Services/RBAC, values)
scripts/                helpers: build-actor-image, build-trident, deploy, render-manifest, kind, e2e
```

## Verification

CI (`.github/workflows/ci.yml`) runs on every push/PR: repo-wide
`gofmt -l .` must be empty, then `go vet ./...`, `go build ./...`,
`go test ./... -race`. Reproduce it locally:

```bash
test -z "$(gofmt -l .)" && go vet ./... && go build ./... && go test ./... -race
scripts/render-manifest.sh   # manifest smoke render (envsubst + YAML parse)
```

The test suite itself:

```bash
go test ./test/          # facade, pool, sessionmap, routekey unit tests
test/e2e/local_e2e_test.go   # full protocol surface against a docker actor
scripts/e2e-kind.sh      # end-to-end against a kind substrate install
```

Manual Open WebUI checklist: connect server → models appear → chat turn with
claude-code streams and approvals → Stop → continue → terminal panel + upload →
second concurrent chat gets its own actor → idle pod freed → reopen chat resumes
mid-conversation.

## License

Apache-2.0. Adapted components from agent-substrate/substrate keep their
license headers; see `third_party/ateapi/NOTICE`.
