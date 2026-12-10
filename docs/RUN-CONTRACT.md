# The run contract: `fenders-shim`

How a launcher runs one guest in a VM with `fenders-shim`, and what the shim
asks of the run channel it is given. `fenders-node` is one such launcher; a
host may bring its own node layer and use only the sandbox bundle
(`fenders-sandbox-<commit>.tar.gz`: `fenders-shim`, `launch`, `compile`,
`runtime.elf` and `SHA256SUMS`, from the same build as the worker bundle).

## Compatibility

The spec carries `"protocol": 1`. A change that an existing launcher or run
channel would break on (a field removed or changing meaning, a call
changing shape, an exit status changing meaning) takes a new protocol number,
and the shim keeps accepting the previous one for at least one release.
Adding an optional field or an answer a launcher may ignore keeps the number.
The shim refuses a spec field it does not know, so a launcher sends only what
this document names.

## Starting a run

```text
fenders-shim [--local-destinations] < spec.json        a run
fenders-shim [--local-destinations] warm               a warm shim, then its run
```

Start it in a cgroup (v2) of its own, delegated to it: it puts the VMM in
`<cgroup>/vm`, holds the guest's memory there and reads `memory.events` for
the run's end. Started as root it drops to the spec's `uid` and `gid`
(required then, and non-zero); `launch` and `runtime.elf` must be readable by
that uid. It needs `/dev/kvm`.

`--local-destinations` lets the guest's outbound policy name loopback and
private addresses (a test host). The shim confines itself, once started, to
connecting to its run channel's port and a resolver's.

**Standard input** is the spec, JSON, at most 1 MiB.
- A run: the whole spec, then end of input.
- A warm shim: one line, the warm spec (`"warm": true` and the machine
  fields, no `run`, `channel` or `launcher`; `guest.mode` must be
  `command`). It boots the VM, loads the component and prints `warm`. The
  next line claims it: `{"run", "channel", "launcher"}`, and the VM goes on
  as that run. Standard input closing before a claim discards it (exit 0). A
  warm shim serves one run.

**Standard output** carries the shim's word to its launcher, one line each:
`warm` (a warm shim is ready to be claimed) and `ended` (the run has ended,
before the shim finishes reporting it).

**Standard error** is the shim's log, in `FENDERS_LOG_FORMAT` (`text` or
`json`, levels from `RUST_LOG`), one write per line. Its last line about a
run is `run ended`, with the end report's fields. It never logs the spec or
the credential.

**Stopping:** `SIGTERM` or `SIGINT` ends the run: the VM is torn down and the
run reported `stopped`.

**Exit status:**

| Status | Meaning |
|---|---|
| 0 | The guest posted its outcome (or a warm shim was discarded) |
| 1 | The run ended without the guest's outcome: the shim posted a failed one, or could not |
| 2 | Usage, or a spec it refused, or one it could not read |

## The spec

| Field | |
|---|---|
| `protocol` | `1` |
| `run` | `{execution, generation, trace_id?}`: `execution` 1–128 of `[A-Za-z0-9_-]`, `generation` a non-negative integer, `trace_id` 1–128 of `[A-Za-z0-9-]` |
| `channel` | `{endpoint, credential, trust}` (below) |
| `artifact` | `{component, component_sha256?}`: the absolute path of the compiled component (`.cwasm`, by this build's `compile`), and its SHA-256, checked when given |
| `runtime` | `{dir}`: where `launch` and `runtime.elf` are, when not beside the shim |
| `uid`, `gid` | The run's ids, both or neither, non-zero |
| `cpu` | The host CPU the VMM is pinned to (default: the first allowed one) |
| `share_core` | `true` lets the VM share a core with another run at the same moment; by default it has a core-scheduling cookie of its own |
| `launcher` | `{id, key, uid}`: a launcher that tracks the run over the shim's link socket (`fenders-node`); omit it otherwise |
| `guest` | The guest's configuration (below) |
| `warm` | `true`, in a warm spec only |

`channel`:
- `endpoint`: `https://host[:port][/prefix]`, no user, query or fragment.
  Every call below is under the prefix.
- `credential`: the per-run bearer, 1–4096 visible ASCII characters, sent as
  `Authorization: Bearer` on every call. Mint one per run: the shim and
  everything in its cgroup hold it.
- `trust`: `{ca_pem, pin?, server_name?}`: the PEM roots the endpoint's chain
  must lead to; optionally the lowercase hex SHA-256 of its certificate's
  SubjectPublicKeyInfo; and the name its certificate is for, when not the
  endpoint's host.

`guest` (checked as `fenders_node::core::validate_spec` checks a node launch):

| Field | |
|---|---|
| `artifact` | The component's SHA-256 (lowercase hex) |
| `mode` | `command` (runs to its end) or `http` (serves requests until its lifetime) |
| `cpu_percent` | The VM's CPU share |
| `guest_memory_mib`, `host_memory_mib`, `wasm_memory_mib` | The VM's memory, the cgroup's limit for VM and VMM, and the guest's linear memory |
| `fuel`, `fuel_refuel`, `instances`, `tables`, `memories`, `table_elements`, `wasm_stack_kib` | Wasmtime's limits |
| `lifetime_seconds` | The run's wall-clock limit |
| `request_timeout_ms`, `http_concurrency` | An HTTP run's per-request limit and concurrency |
| `host_origin` | The origin the guest calls the platform at (`http://host[:port]`); its calls go to the run channel. Without it the guest can call nothing |
| `host_origin_concurrency` | Relayed calls at once (1–64, default 16) |
| `env` | The guest's environment (strings) |
| `output` | `{redact_env: [NAME…]}`: capture the guest's standard output and error, with those variables' values masked. Without it nothing is captured |
| `tcp_allow`, `http_allow`, `http_public_targets`, `http_runtime_digest`, `http_trust`, `dns_server` | The guest's own outbound network policy. Without them it has none |
| `egress_budget` | Holds outbound bytes to grants from the run channel (`/v1/run/egress`) |
| `run_context` | Opaque context the guest is given |

`network_start_blocked` and `network_deadline_ns` are refused by the shim.

## The run channel

The endpoint serves the run. Every call carries the run's bearer and
`runtara-trace-id` when the spec has a trace id.

**Relayed guest calls.** Whatever the guest sends to its `host_origin` is
forwarded to the endpoint, path and query unchanged, with the run's bearer.
The guest's own `Authorization`, `Cookie`, hop-by-hop and the shim's own
headers are dropped. Bodies are at most 4 MiB. The guest posts its outcome
here too: `POST /v1/run/outcome`. The shim notes that it was accepted (a 2xx
answer) and then does not post one itself. The guest cannot reach the shim's
own paths: `/v1/run/output`, `/v1/run/egress`, `/v1/run/http/...`.

**The shim's own calls:**

| Call | When | Body | Answer |
|---|---|---|---|
| `POST /v1/run/outcome` | The run ended and the guest posted no outcome | `{code, message, category, severity: "error", retryable: false, attributes: {source: "fenders-shim", exitCode, signal}}`, headers `runtara-outcome: failed` and `Idempotency-Key: fenders-shim-outcome-<execution>-<generation>` | 2xx. Retried a few times while unreachable or failing |
| `POST /v1/run/output` | `guest.output` was given | `{format_version: 1, capture_id, first_sequence, last_sequence, closed, interrupted, redaction, redacted_env, records: [{sequence, at_ms, stream, bytes (base64)}]}`, in bounded batches | 2xx. A refusal (4xx) ends capture; the run goes on |
| `POST /v1/run/egress` | `guest.egress_budget` was given | An ask for bytes | `{revision, state, ceiling_bytes, ttl_ms}`; `429` when nothing is left |
| `POST /v1/run/http/next`, `POST /v1/run/http/response/<id>` | `guest.mode` is `http` | | The next request to serve, or `204`; the guest's answer |

Codes the shim posts: `STOPPED`, `OUT_OF_MEMORY`, `GUEST_KILLED`,
`NO_OUTCOME` (exit 0 without an outcome), `GUEST_VIOLATION` (the guest broke
the launcher's interface), `GUEST_FAILED`, `LAUNCH_FAILED`, and the outbound
limit's own.

## The end report

The `run ended` log line's fields: `execution`, `generation`, `state`
(`exited`, `failed` or `stopped`), `reason`, `code` (absent when the guest
posted its outcome), `exit_code`, `signal`, `outcome` (`guest`, `host` when the
shim posted one, or `none` when it could not) and `egress`.
