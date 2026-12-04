# Status and limits

What Fenders does today, how that was shown, and every limit known. Update
this file in the same change that alters what works or a limit.

Fenders is pre-1.0. It has **not** been qualified for hostile public
multi-tenant operation, and no release has been cut. Everything under "Works"
was shown end to end on a real KVM node, but on one development machine acting
as both control plane and node.

## How it works (the shim model)

- `fenders-node` is the enrolled agent. It heartbeats to its control peer over
  pinned mTLS, takes assignments, compiles components in a confined worker
  dropped to a dedicated unprivileged UID/GID (`--compiler-uid`, defaulting to
  `run_uid_base - 1`, with `PR_SET_DUMPABLE=0`), and starts each run as a
  `fenders-shim` in its own cgroup (with 64 MiB per-run overhead and bounded
  shim CPU reconciled against node/control-plane admission), with a uid of its
  own. `fenders-shim` is included in signed release manifests and staging
  verification, fails closed if started as root without `uid`/`gid`, and
  canonicalizes host-origin request paths before refusing `/v1/run/`.
- The native VMM scrubs host file metadata on `newfstatat`/`statx`
  (`AT_EMPTY_PATH`) for non-mounted descriptors, refuses UDP socket creation
  and `bind` when no DNS server is configured, sets `FD_CLOEXEC` on inherited
  `component_fd`, and closes `/dev/kvm` and VM file descriptors before
  entering the running seccomp filter.
- `fenders-shim` owns the run's VM for its whole life. It relays the guest's
  host-bound origin to the **run channel**: an HTTPS endpoint the control plane
  names per launch, with a per-launch bearer credential and trust. It reports
  how the run ended and its outbound byte totals. Shims outlive the agent and
  are reattached when it restarts.
- A guest's relayed call goes on an HTTP/2 connection of its own, its answer
  streamed back as the endpoint sends it, with no deadline or size limit of
  the shim's: HTTP/2 pings, the guest's own timeout and the run's lifetime
  bound it. To an endpoint without HTTP/2 the answer is read whole, at most
  8 MiB, within 60 seconds. 16 calls are relayed at once unless the launch
  sets `host_origin_concurrency` (1 to 64); a guest's further calls wait for
  one to end. A request body is at most 4 MiB, held while it is sent.
- A launch spec carries `protocol`, `run` and `channel`, and a `mode`:
  `command`, or `http` for an app that serves requests.
- Every further capability is opt-in per launch spec (`output`,
  `egress_budget`, `mode: http`). A launch that does not ask takes the plain
  path: output to `/dev/null`, and no extra socket or call. Every launch has
  one pipe for its launcher's own messages, which its shim logs: the first
  64 KiB and the last 16 lines.
- A node does not start on a host whose KVM has nested virtualization
  enabled, unless told `--nested-virtualization`: no run uses it, and it is
  host kernel code a guest has no business near.
- Outbound access is the static policy in the launch spec: `tcp_allow`,
  `http_allow`, trust, and for public HTTPS origins the addresses they resolved
  to. It does not change while a run lives; a permission is taken back by
  stopping the run.
- A node refuses a run destinations on its own host and link (loopback,
  link-local, unspecified, multicast, broadcast) unless started with
  `--local-destinations`, as a local environment's node is.
- A run makes sockets and connects them at up to 1,000 calls at once and 200
  a second after (a connection is two); past that a call is refused with
  `EAGAIN`. The numbers are the launcher's, not a tenant's to set.
- The node keeps nothing about a run on disk. A lost run is recovered by its
  control plane.

## Works

| Area | What | Repeat it with |
|---|---|---|
| Embedding, two tenants | An operator credential creates tenants and scoped keys; each key uploads, deploys and runs; neither sees the other; no console is served | `scripts/verify_embedding_live.sh` |
| The management API | The probes with no credential; one name for a workspace; lists by pages; refusals with a status and a code of their own; a secret rotated and given to a run; deletions refused while in use and made once not; the audit trail as a key and as the operator read it; a workspace suspended and deleted | `scripts/verify_management_api_live.sh` |
| Commands | A command run through the workload API and a manual run of a deployed app, recorded with their exit | `scripts/verify_run_channel_live.sh` |
| Run output | Standard output and error read through `GET …/apps/APP/logs`, with the values of the run's secrets masked | `scripts/verify_output_live.sh` |
| Connections | An app reaches the TCP endpoints and public HTTPS origins it was given and nothing else; removing one stops the runs that hold it | `scripts/verify_connections_live.sh` |
| Outbound byte limit | A run with a connection sends only what the tenant's monthly transfer allowance grants, and is ended when it would send more | `scripts/verify_egress_limit_live.sh` |
| HTTP apps | An app with the HTTP trigger has a URL; bodies stream both ways; it scales between `scale.min` and `scale.max` executions; a new release takes over without failed requests | `scripts/verify_http_live.sh` |
| Gateway limits | A request target too long for a shim is refused and wakes nothing; such requests do not end a starting app's execution; requests their clients abandon hold none of the transfer allowance and none is left in flight | `scripts/verify_gateway_limits_live.sh` |
| Edges | A control process and two registered edges on one database: the live checks above pass with clients and shims reaching one edge and the other's apps passed to it; through the two, 1,530 requests a second to one app and 2,168 across four workspaces; the database paused for 60 seconds under load, 124,921 requests answered 200; an edge killed under load, its app served by the other 15 seconds after. One machine for all of it ([the measurement](edge-plan.md#evidence)) | `LOCAL_SPLIT=1 LOCAL_EDGES=2 scripts/local_env.sh up`, then the live scripts and `scripts/measure_gateway.sh` |
| Gateway throughput | 1,325 requests a second to one app and 1,563 across four workspaces, from 32 clients, with no transaction under the mutation lock for a request to an app that serves (78 and 88 before, at about 2.8 such transactions a request); one machine as control plane, PostgreSQL and node ([the measurement](gateway-accounting.md#4-evidence-and-documents)) | `scripts/measure_gateway.sh` |
| WebSocket | The gateway holds connections for an app and gives it their events as requests | Shown with a headless browser as the client; that check is not in this repository yet |
| A shim asked to stop | Once its run is over, a shim holding the run's end for its launcher ends at once on SIGTERM | `scripts/verify_shim_stop_live.sh` |
| The launcher from inside its VM | A test guest booted in place of the runtime: what a guest learns of a host file, threads and their exits, a pointer outside the guest, the socket rate; and from outside, that everything the launcher holds closes on exec and its own filter is on every thread | `scripts/verify_launcher_guest_live.sh` |
| The shim alone | One component under `fenders-shim` against a stub run channel, with no node or control plane | `scripts/shim_standalone.sh` |
| The control plane | Tenants, projects, API keys, secrets, uploads and inspection, apps and schedules, usage accounting, backup and restore | `make test` |
| Confinement | Confined compilation and the artifact cache; the launcher's Landlock and seccomp; the shim's own (read-only filesystem, its run channel's port, a refusal list); per-run cgroups and uids | `make verify-confinement`, `scripts/verify_network_native.sh`, `cargo test -p fenders-node --test shim_confinement`, `scripts/verify_destinations_live.sh`, `scripts/verify_hypercalls_live.sh`, `scripts/verify_msr_filter_live.sh` |

## Does not work

| Feature | State |
|---|---|
| Undoing a deletion | A deleted workspace, project or node is gone to the API for good. Its row stays in the database, with what was used and done under it; nothing restores it |
| Pause and resume | The API has no such request; a run can only be stopped (`POST …/apps/APP/runs/RUN/cancel`) |
| Worker host qualification | There is no harness that qualifies a new host for production |
| A user interface | None is included. `Store::with_assets` lets a wrapping binary serve its own |

## What has changed under `/v1`

`/v1` is not yet stable: nothing is released, and these changes were made in
place. Each breaks a client written against what was there before.

- **One name for a thing.** A workspace's routes are under `/v1/workspaces`,
  the operator's among them: creating one is `POST /v1/workspaces`, and its
  keys, limits and lifecycle are under `/v1/workspaces/W`. `/v1/tenants/…`
  is no longer answered. A connection is `…/connections`;
  `…/external-endpoints` is no longer answered. The operator's changes
  require an `Idempotency-Key` wherever a key's do.
- **An operation is what was asked.** It has `id`, `kind`, `resource_id`,
  `state`, `error`, `created` and `updated`, and no longer the key and hash
  of the request that asked it, the revision it aimed at, or the ids of its
  workspace and project. Cancelling a run answers an operation of kind
  `cancel-run` whose `resource_id` is the run, not `stop` of an execution.
- **`workspace_id`, not `tenant_id`,** in every answer that has one,
  `GET /v1/me` among them.
- **Answers are chosen, not rows.** A workspace, a project, an artifact, a
  connection, a node and the egress policy are answered with the fields
  the contract names and no others. Gone with that: `display_name`,
  `settings_revision`, an artifact's `retired_at`, the policy's
  `singleton`, and a TCP connection's `network_id`, `database`, secret ids
  and `ca_certificate`.
- **A project's `name` is the name it was given.** It was the slug, with the
  given name in `display_name`. The slug is `slug`. The same in a usage
  answer's `projects`.
- **Every list is a page.** Workspaces, projects, artifacts, secrets,
  connections, operations, nodes and API keys were bare arrays (API keys
  an object with `items` alone), some cut at a thousand rows without
  saying. Each answers `{items, next}`, newest first, at most 100 at once,
  with `limit` and `before`. Workspaces, projects and nodes were oldest
  first. The app list no longer has `offset`, and usage history no longer
  `next_before`. A version list's `next` is a string. A query parameter a
  list does not take is `400`.
- **A diagnostic says what happened, not where to click.** It is `code`,
  `summary` and `detail` (and `observed_at` of a placement). `actions`,
  with its labels and targets for a screen, is gone, as are the sentences
  that sent a reader to Fenders support: the product built on this says
  what its own users should do.
- **A deletion has no body.** `DELETE …/apps/APP` takes the app's revision
  as `?expected_revision=`; a body is `400`.
- **A suspension's key is its header.** `request_key` in the body of
  `POST …/lifecycle` is `400`; the key is `Idempotency-Key`.

Not a break: `PATCH /v1/workspaces/W` may name the `allowance_revision` it
was decided on as `expected_revision`.

Added since, and not breaks: `GET /healthz` and `GET /readyz`;
`GET /v1/workspaces/W` and its `…/audit`; `PUT` and `DELETE` of a secret;
`DELETE` of an artifact, a project (and `PATCH` to rename one), a node and
a workspace.

## Limits

### Embedding and tenancy

- A workspace may have 256 projects, 4096 secrets, 4096 apps and 1024
  credentials that still open anything, and its credentials may make 600
  changes a minute between them (counted in memory, as the gateway's rate
  is). These are constants. Audit records, operations and request receipts
  are kept for good: their growth is bounded by that rate, not by a
  retention. A record made before the trail kept a record's project has
  none, and is not shown to a key of one project.
- The operator credential is one bearer token, written to
  `STATE/operator.token` at first start. It is not scoped; whoever holds it
  can do anything. It is valid for as long as it is that file's: to replace
  one that leaked, delete the file and start the control plane again, which
  writes a new one and revokes the old.
- A tenant's key lives at most 30 days. A host product re-issues it with
  the operator credential.
- The OpenAPI contract (`/api/openapi.json`) describes every route the
  management API answers, the operator's among them (tagged `operator`), and
  a test fails when the two differ. Every answer has a schema, and the
  tests hold what the API answers to it: one asks every operation, and the
  API tests check each answer they are given. The schemas were written from
  what those tests are answered, with no node attached, so a field is
  called required only where it identifies or dates a thing, and a few
  parts no test produces (an app's connection entries, a component's
  imports) are described only as objects. A workspace, a project, an
  artifact, a connection, a node, the egress policy, an operation and a
  diagnostic are described exactly: a field the contract does not name is
  not answered. The rest may carry fields it does not name; do not depend
  on one.
- The node's control protocol has no written, versioned specification: the
  `fenders-node-protocol` crate and the control plane's `/internal` routes are
  the reference ([EMBEDDING-NODE.md](EMBEDDING-NODE.md)).
- There are no people in the API: no sign-in, sessions, users, roles,
  invitations or mail, and nothing is served but the API, its contract and
  two probes (`/healthz`, `/readyz`) that say only whether it is up.
  A credential is the operator's, or a tenant's key with a list of
  permissions; a product with users and roles issues keys that carry what
  it has decided, each with a `label` of its own that the audit trail
  records with every change the key makes.
- Only the operator's credential issues, lists and revokes a tenant's keys,
  and suspends or resumes a workspace (`POST /v1/workspaces/TENANT/lifecycle`).
  Its routes are listed in [EMBEDDING-API.md](EMBEDDING-API.md); every
  other route is one a key may be given. The routes that started a workload
  without an app, granted network access or made an ingress route directly,
  and a workspace's settings, are gone.

### Run output

- No durable copy on the node. Output not delivered within 5 seconds of a
  run's end, or held when a shim is killed, is lost, and the run's output
  reads as incomplete.
- Output is stored in the control plane's PostgreSQL: at most 1 MiB a run and
  64 MiB a tenant, for 7 days.
- Masking is of literal values; a program that encodes a secret before
  printing it is not caught. A secret is at least 4 bytes, so that masking
  one does not blank its output; one stored before that limit is masked as
  it is. The node is trusted to mask, as it is trusted
  with the secrets themselves.
- Following lags by about 200 ms and polls; nothing is pushed.
- The output of a run that was stopped is not closed by its shim, so it reads
  as still being collected.
- App runs never reuse a warm shim. The node's `--warm-runs` served
  workloads started without an app, which the API no longer starts, so
  nothing reaches it at present.

### Connections

- A removal is enforced by the node stopping the run. A node the control
  plane cannot reach keeps its runs, with their access, until it can be
  reached or they end; the removal stays pending meanwhile.
- A run does not follow its origins' DNS: the addresses are those of its
  start.
- Revoking a grant given to a deployment stops all of that deployment's
  running executions, not only those launched after the grant.

### Outbound byte limit

- It is enforced only on a node registered as requiring it
  (`egress_budget_required`) and started with `--egress-budget`. On any other
  node a run with a connection is unlimited. Every node that runs untrusted
  tenants must require it.
- A grant needs the control plane. When it cannot be reached a run's grant
  lapses within 10 seconds and the run ends as `outbound-grant-expired`.
- A run alive across the end of a UTC month cannot renew its grant and ends.
- A running run holds at least 256 KiB of the allowance, and up to 16 MiB
  more than it has sent, until it ends. The control plane holds it to that:
  a shim says what its run has sent with each ask, and is granted no more
  than brings what is unsent to that much.
- A run whose shim is killed with it has no final total: all it held is
  counted as used.
- What is counted is payload handed to sockets the guest opened, not packet
  headers, retransmissions or anything received.
- A new launcher has a new digest, which the operator must approve for a node
  before it is given limited runs.

### HTTP apps and WebSocket

- Every byte of every request, response and WebSocket message passes through
  the edge that owns the app: the process whose memory its request exchange
  and WebSocket connections are in. One process (`--role all`) is every
  app's. An app is as large as one edge can serve, and a restart of its edge,
  or the edge's loss, closes its WebSocket connections and loses its requests
  in flight; a lost edge's apps are given to another 15 seconds after it was
  last heard from.
- A request that reaches an edge that does not own its app is passed to the
  owner over mutual TLS, once: on a connection for clients' requests, apart
  from shims' asks, which take 4096 streams at once each. Measured, 30 apps'
  requests went at 3,100 to 3,200 a second passed on and 3,400 sent to their
  edge, p99 about 20 ms either way. A listener serves 2048 connections from
  one address; a load tool past it sees refused connections, not the
  gateway failing. With N edges behind a plain TCP balancer, (N-1)/N of
  requests take the hop. `GET /v1/edge-routes` is the
  map a balancer that routes by host name sends them by instead.
- Throughput was measured on one machine only (see Works); 16 MiB responses
  went at 3 to 4 a second from 4 clients.
- A request is handed out once and never replayed: 503 if no execution took
  it in 10 seconds, 504 if taken and not answered, 502 if the app failed.
- A request body is at most 64 MiB and a response 1 GiB; a response may last
  15 minutes and is cut after 60 seconds of silence. These, and the
  connection limits (1000 an app, 4000 a tenant), are constants.
- Measured with 1,000 HTTP apps of the test component in one workspace on
  one machine (8 executions at once): the scheduler's pass took about 60 ms
  with all of them idle, as it passes over an idle app with nothing waiting;
  1,000 deploys were taken in 29 seconds. A request to an idle app was
  answered in 1 to 3 seconds, the slower ones making room by eviction: each
  step of a wake (placement, start, the shim's first ask) waits on a loop
  that runs once a second.
- One request to each of those 1,000 idle apps at once, through two edges,
  with the node's CPU overcommitted four times (1600% declared on 4 CPUs'
  share, 64 executions of the smallest size): 64 answered 200, every slot,
  in a median of 5.8 seconds; the 936 others 503 `HTTP wake deadline
  exceeded` after ten seconds. No app was blocked, heartbeats kept on, and
  every app went back to idle.
- A wake is admitted without the mutation lock: the first request of an
  edge to an idle app records a reservation and tells the scheduler, whose
  pass wakes and starts it; others to the same host name wait in memory
  for it ([`wakes`](../crates/fenders-control-plane/src/wakes.rs)). Waiting
  requests are asked about together, a few times a second, and bound to the
  execution with the app's row locked, not the mutation lock. A wake that
  does not serve in ten seconds, of a release that has served, returns the
  app to idle (`wake-timed-out`); only a release's first start blocks it.
- A process waits for the mutation lock four transactions at a time
  (`LOCK_WAITERS`), for five seconds at most, then answers 503 `busy`; the
  scheduler's passes, heartbeats and the gateway's flush do not wait behind
  requests. A read that runs out of time while the database answers a
  question on a connection of its own is `busy`, not an outage. A process
  holds `--database-connections` (16; the local edges 32).
- Time waiting for room still counts toward a release's first start (5
  minutes): deploying more apps at once than a workspace can start within it
  leaves the rest `http-readiness-timeout`, blocked until each is released
  again: of 1,000 deployed into 8 slots, 360 started on the first try.
- A run's output is taken without the mutation lock, and a workspace's
  bound on what it keeps is applied at most once a second. With 60 apps
  each writing a line a request, the database's disk, storing a record and
  a line for each request, bounds the rate: about 1,300 requests a second
  across the 60, against 3,400 to 4,000 across 30 of them.
- Scale-out reacts in seconds and by one execution at a time; a burst beyond
  the queue (64 requests an app) is answered 503.
- An app's executions that have handled no request for 5 seconds give way
  to work of the same workspace waiting for room: an app waking, or a run or
  an app not placed because the nodes it fits on are full ([eviction](../crates/fenders-control-plane/src/eviction.rs)).
  The longest idle go first, and no more of them than the room needed; an
  app stopped so (`evicted`) wakes on its next request, about 0.3 seconds
  on one machine. `keep_warm` keeps an app warm only while nothing of its
  workspace needs the room. An extra execution gives way down to what
  `scale.min` keeps; an app scaling out evicts nothing, and nothing of
  another workspace is ever stopped. A command run refused by the
  allowance (429) evicts nothing: it is not waited for. Idleness is read
  from the gateway's flush, up to a second old.
- The rate limit, and a workspace's requests in flight and WebSocket
  connections, are counted in memory, each process against its share of the
  workspace's limits (`edge_limit_shares`): a restart forgets the last minute,
  and the requests it had. Shares never add up to more than a limit, so
  requests in flight and connections are held to it exactly; the rate may
  pass it by what moves between processes within a minute. An edge new to a
  workspace's traffic while another holds its whole limit waits up to two
  seconds for its share; a workspace at its limit is refused at once.
- A request to an app that serves is admitted from what the gateway holds
  in memory of its host name, which it reads again when it is two seconds
  old, and after any change to what decides whether an app serves: a
  database trigger marks one, and every process listening hears it
  (`fenders_gates`). One a process did not hear (its listener was
  reconnecting) is seen within the two seconds; a request admitted meanwhile
  to an app that stopped serving is not taken, and is answered 503 never
  having run. A request to an app that does not serve is held while the
  scheduler starts it.
- A request's record (`app_http_runs`, the app's events) is written up to a
  second after it ends, or after a second in flight, by the gateway's flush.
  A process that dies takes the records of what it had in flight with it.
  Records the database does not take in time are dropped, oldest first, past
  16384 waiting, and counted in `GET /v1/control-plane/status` as
  `gateway.records_dropped`; what was used is never dropped.
- A request's bytes come out of the gateway's lease of its workspace's
  transfer allowance, for each project with traffic: between 1 and 64 MiB,
  sized by what was drawn in the last five seconds, and given back after 30
  seconds with no request. A lease is held, and so not available to the
  workspace's outbound grants, while it lasts; the usage report says how much
  is leased as `transfer_allowance.gateway_leased_bytes`. Changing the
  allowance takes back what this process's leases hold unused. A request is
  admitted while a block of the allowance (16 KiB) is left.
- A control plane that stops gives its leases back. The lease of one that
  dies, or does not flush for 15 seconds, is charged whole as used, and
  recorded as `transfer_allowance.gateway_conservative_bytes` (and in monthly
  usage history): what it passed is not known. Every flush reconciles all held
  in-memory leases against `gateway_transfer_leases` without double-charging
  already-settled leases, suppresses same-flush re-leasing after a recall, and
  restore activation conservatively settles remaining leases and reservations.
- Connections are limited per listener and per peer address, with unfinished
  handshakes budgeted apart from served connections: 512 served (128 an
  address) on the management and node-control listeners, 8192 (2048 an
  address) on the gateway and the run channel, where a connection that makes
  no request for two minutes is closed. These are constants. They stop one
  address, or sockets that never complete a handshake, from holding a
  listener; they do not stop many addresses acting together. Put a proxy or
  a firewall in front of a listener that faces the internet, and do not
  expose the node-control and run-channel ports beyond the nodes.
- Executions of one app on two nodes were shown only in tests with stand-in
  nodes.
- A run lives at most 24 hours; a cold start is a full launch.

### The run channel

- What a run's launch is (current, its node, whether it is under the
  outbound limit, the queue it takes requests from) is read once and believed
  for two seconds, or until a change to it is heard. A disabled node's runs
  are refused at their next call to the process the operator spoke to.
- An outbound grant's renewal is answered from memory, from revisions the
  grant reserved in the database (2^20 of them); only a grant of more bytes
  is a transaction. A suspended workspace's runs stop being renewed within
  two seconds of the suspension, and their grants lapse ten after.

- Its listener takes no client certificate: a launch's credential is the only
  thing that authenticates a call. The credential is a token under a key
  derived from the control plane's encryption key for this purpose alone
  (nothing else the control plane encrypts, a tenant's secret among it, is
  one), so rotating that key ends the credentials of runs in flight.
- A stored secret's ciphertext names its workspace, project and id, and
  opens only for that row: one copied into another row opens for no run.
  Secrets stored before this are bound once, at the first start after it.
  Whoever can write the database can still insert a credential or an
  execution: the encryption at rest protects against reading the database
  and against moving a secret, not against every write.
- The launcher's control socket also accepts pause and resume; a shim sends
  it only grants and status, over a socket pair nothing else holds.

### Edges and the database

- An edge (`--role edge`) runs under its own `fenders-edge` system user
  (separate from `fenders-control`), holds the database credential and the run
  channel's derived key, not the encryption key: it opens no tenant's secret.
  `--internal-host` binds internal listeners (`9091`, `9093`, `9095`, `9096`)
  separately from internet-facing ports (`9090`, `9092`). It does not migrate
  the schema, and starts only against the one it was built for. The database
  credential is the control process's; a role limited to the tables an edge
  uses is not yet made.
- In split mode (`--role control` with registered edges), idle teardown and
  eviction close the owning edge's gate over an authenticated mTLS + short-lived
  Fernet-token RPC (`POST /_internal/close-gate/{app_id}`) before stopping an
  app. Restore fencing revokes all registered edge pins and clears `app_edges`,
  `edge_limit_shares`, `gateway_observations`, `gateway_sessions`, and pending
  rollout candidates.
- While the database cannot be reached, an edge serves what it knows, for
  up to `--serve-stale-seconds` (600): requests to apps that serve (including
  forwarding foreign apps using cached ownership), out of the leases it holds,
  and shims' requests and grant renewals. What needs the database (an app not
  known or not serving, a lease run dry, more outbound bytes, run output) is
  answered 503 at once. A database that hangs is taken for gone after two
  seconds (five for the flush). Past the bound nothing is served from memory,
  and `/readyz` says not ready.
- A control process that could not reach the database does not take
  sessions for dead until it has reached it for 15 seconds again.
- The scheduler's placement of apps on edges counts apps, not their traffic.
  An edge is live while it flushes and for 15 seconds after (`edges.seen`),
  so one restarting keeps its apps; apps placed elsewhere while an edge was
  away go back to it only when idle, 64 a second at most.

### Nodes

- Runs are given uids from `--run-uid-base` (600000 by default), one each.
  A node refuses to start when one of them is an account's or within a
  subordinate uid range of its host, or when another node on the host
  already runs from the same base.
- With `--warm-runs`, booted shims wait for runs like the ones they were
  made after, up to 32. Each is counted against the node's instances and
  memory as a run is, and gives way when a run needs its room. Each holds
  the environment (secret values included) of the launch it was made like,
  for up to ten minutes; all are discarded when any run on the node is
  stopped, as a removed connection stops runs.
- A node's compiled-artifact budget (512 MiB by default) is shared by every
  workspace it compiles for. An entry not in use is kept for an hour, but
  one over a minute old gives way when an upload would otherwise be refused:
  a workspace that fills the budget makes the next compile again, it does
  not keep it out. Compiles are taken up in turn among workspaces.
- Any enrolled node may be given any workspace's upload to compile, and its
  verdict is taken: a node is trusted with components as it is with
  secrets.

### Confinement

- A run's shim is confined once it has started its VMM: no new privileges, a
  read-only filesystem, TCP only to its run channel's port and a resolver's,
  and system calls it has no use for refused. That refusal is a list, not
  the allowlist the compiler and the VMM have: a call not on it is allowed.
  A warm shim is confined when it is claimed, not while it waits.
- On a host with sibling hardware threads, each run's VM has a
  core-scheduling cookie of its own: two runs never share a core at the
  same moment, and a sibling stands idle when its core's run has nothing
  for it. Capacity counted in logical CPUs is then less than it reads when
  every CPU is busy with a different run. A node started with
  `--share-cores` lets runs share a core, and says so in its log.
- The kernel holds a VM's cgroup to the run's own destinations (its
  `tcp_allow` pairs and the resolver's port 53, no IPv6) when the shim is
  root, as a node's is. A shim that is not root has the launcher's check
  and Landlock's port numbers only.

### Tests

- Some live harnesses under `crates/fenders-control-plane/tests/cases/`
  (`agent_upgrade_*`) were written for the node before shims; they compile,
  cannot pass and are `#[ignore]`d.
- The control-plane suite is run with `--test-threads=4`; at full parallelism
  a varying handful fail under load and pass when rerun.
- Code kept for features not yet rebuilt on shims (the `freeze` and `settle`
  actions of `egress_budget.rs`, pausing in the node, lease
  validation in the node) is exercised only against stand-ins.
