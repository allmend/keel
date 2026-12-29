# Changelog

All notable changes to Keel are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

### Removed

- `keelctl` binaries for Intel Macs (`macos_x86_64`); 0.28.1 is the last
  release with one. Apple silicon stays supported.

## [0.28.1] — 2026-12-29

The first complete release of 0.28: 0.28.0 was published as a container
image only, without binaries or a release page. Replace that image if you
use `udp` listeners (see Fixed). Coming from 0.27.0, read the 0.28.0
section too: it has everything new, and three security fixes that are a
reason to upgrade.

### Changed

- Release binaries and the container image are built with a pinned Rust
  version, 1.101.0, instead of the newest one on the day.

### Fixed

- `keelctl` for macOS builds again. GitHub retired the build image it used,
  which stopped the 0.28.0 release before its binaries were published.
- A worker replaced on push, reload or upgrade no longer exits before its UDP
  listeners have handed over. In 0.28.0 flows could be lost, and a new worker
  that heard nothing from the old one left datagrams unanswered for up to 90
  seconds.

## [0.28.0] — 2026-12-29

### Security

- A pushed or replicated config whose file names leave the config directory
  (`../x`, `/x`, a dot-file) is refused; before, the control worker wrote
  such a file where the name pointed, as `keel.control_user`, on every node.
- Vhost names match without regard to case or a trailing dot. `Host:
  ADMIN.example.com` or `admin.example.com.` no longer falls through to a
  wildcard vhost, past the named vhost's `allow` and `deny`.
- `tcp` listeners in `terminate` and `reencrypt`: a TLS handshake, with the
  client or the backend, gets 10 seconds. A client that connected and sent
  nothing held its connection for good.

### Added

- A leader that stops hands leadership over first: on `keel upgrade`, a
  stop or restart, and `keel cluster demote`, it asks the most up-to-date
  voter to start an election and waits until it leads. No election timeout
  passes. `cluster demote` names the new leader and no longer can re-elect
  the node it ran on.
- `keel upgrade` / `keelctl upgrade` / `SIGUSR2`: the binary on disk runs in
  place, same PID, without dropping a connection. Tried first; a binary
  that does not run with the config is refused. Counters continue.
  `keel_build_info{version}`.

### Changed

- Listeners, `cache`, `access_log` and the `keel` block of the config
  directory apply on push or reload by starting new workers. Old workers
  stop accepting and finish their requests, WebSockets and TCP
  connections, at most `keel.drain_timeout` (1h); UDP flows move to the
  new workers with their upstream socket. Metrics
  `keel_workers_draining`, `keel_worker_replacements_failed_total`.
- `node.hcl` applies on reload: `keel.workers` by new workers, `metrics`,
  `control` and `cluster` by a new control worker. Users and paths still
  need a restart; such a change is refused and logged.
- Pools reload live: pools and backends added or removed, weights,
  algorithms, `health_check`, `passive`, timeouts and `retry`. Open
  connections are untouched; what stays keeps its state; what goes drains.
- Dependencies updated, among them pingora, tokio, rustls 0.23.49, nix 0.32,
  redb 5 and hcl-edit 0.10. Keel's own timestamps use `time`; chrono,
  unmaintained (RUSTSEC-2026-0543), is no longer a direct dependency.

## [0.27.0] — 2026-10-21

### Changed

- **Breaking: named listeners.** `listener "<name>" { protocol, addresses,
  port }` replaces `listener "<protocol>" "<ip:port>"`. Every node binds
  the listed addresses it has; `keel status` and `keel_listener_bound`
  show which. Logs and metrics name listeners. IPv6 sockets are v6 only.
- **Breaking: no host names.** Backends, `metrics`, `control.remote` and
  `cluster` take `ip:port`, listeners IPs. Keel resolves no names.
- A checked backend gets no traffic before its first probe. Workers serve
  once every checked backend has a verdict.
- TCP `reencrypt` sends no SNI; `tls_verify` checks the backend
  certificate against its IP.
- HTTP access-log errors name the failing side: `upstream_connect`,
  `upstream_timeout`, `upstream`, `downstream`, `internal`. Only backend
  failures count in `keel_backend_connection_errors_total`.

### Added

- `allow`/`deny` on vhosts, routes and `tcp`/`udp` listeners: 403, close or
  drop, error `denied`. Clients behind `trusted_proxies` are read from
  `X-Forwarded-For`. Live on push.
- Timeouts and limits. Pools: `connect_timeout` (3s), `read_timeout`,
  `write_timeout`, `idle_timeout` (60s), `retry` on another backend after a
  failed connect. A backend timeout is 504. `keel`: `keepalive_timeout`
  (75s), `body_timeout` (60s), `max_header_size` (64K, 431). Vhost and
  route: `max_body_size` (413). `tcp` listeners: `idle_timeout` (1h).
- `-o json` on every `keel` and `keelctl` command.
- Container image: users `keel` (10001) and `keel-control` (10002), so a
  root start drops privileges. User and group settings take numeric ids.

### Fixed

- RUSTSEC-2026-0382, RUSTSEC-2026-0383: rustls-webpki 0.103.16,
  webpki-root-certs 1.0.10.
- Access logs renamed or removed by logrotate are reopened within a second.
- Requests Keel answers itself (ACME, redirects, `default_action`) are
  logged under their vhost, not as `no_route`.
- A WebSocket closed by the client was logged as `upstream_connect`.

## [0.26.0] — 2026-10-19

### Changed

- **Breaking: configuration is HCL.** Node file `/etc/keel/node.hcl`;
  the config directory holds `keel.hcl` and other `*.hcl` files, a
  `*.yaml` file there is a load error. Named things are labeled blocks:
  `listener "<protocol>" "<address>"`, `pool "<name>"` with
  `backend "<address>"`, `vhost "<host>"` with `route "<path>"`,
  `health_check "<type>"`, `certificate "<host>"`, ACME
  `issuer "<name>"`. Values: literals, `local.<name>` from `locals`
  blocks, string templates; functions, operators, conditionals and `for`
  are refused. No conversion tool, no upgrade path for stored state. See
  [Configuration](docs/configuration.md#the-language).
- **Breaking:** keelconfig files and `members.hcl` (was `members.yaml`)
  are HCL. Earlier keelconfigs are not read; issue new ones with
  `keel credentials create`.
- Listeners name their protocol: `http`, `https` (was `tls: true`),
  `tcp` and `udp` with `pool` (were `tcp_pool`, `udp_pool`).
- Time settings are durations from `1s` (`s m h d w y`):
  `keel.grace_period`, `keel.udp_flow_timeout` (were `*_seconds`),
  `cache.ttl` (was seconds), `tls` check `min_valid` (was
  `min_days_valid`). No `ms`: health checks run at most once a second.
- Refused at load: unknown attributes, a vhost with both `pool` and
  `route`, a path routed twice in a vhost, two listeners on one address,
  an HTTP listener with a pool. Errors give file, line and column.
- Health checks run once per node, in the control worker, not once per
  worker. Workers read the verdict from shared memory: all act at once, a
  new worker starts with the current verdict, verdicts hold while the
  control worker is down. `icmp` uses one socket pair, in the control worker.
- `http` health checks pass on 200–399 by default, so a redirecting
  `path` is healthy; `expect_status = ["200-299"]` restores the old rule.
  `expect_status` takes ranges: `[200, "204", "300-308"]`.
- UDP datagrams dropped without a flow (`no_backend`, `flow_limit`) are
  logged once a second per listener and reason, counts in `packets_in`
  and `bytes_in`. Was one line per datagram.

### Added

- `keel backend activate <address>`: return a drained backend to
  service, on every node. `drain` and `activate` take `ip:port`, or an IP
  for every backend on it.
- `keel config validate [node.hcl]`: load as a start or reload would,
  without a running node. Exit 0 valid, 1 not (error on stderr).
  `--full` prints every file, `--diff` changes since the applied version
  marked reload or restart, `--list` files not in canonical format,
  `--write` fixes them, `--check` exits 3 for them. See
  [Checking a configuration](docs/configuration.md#checking-a-configuration).
- `--no-color` (or `NO_COLOR`) on every command.
- `keel_pool_backends{pool, state}`: backends per pool that are available,
  unhealthy, ejected or draining. Alert rule `KeelPoolNoAvailableBackend`
  in `contrib/`.
- `keel_cache_requests_total{pool, vhost, result}` and
  `keel_cache_hits_total{tier}`.
- HTTP access entries carry `"type": "http"`.
  [Access logging](docs/access-logging.md#containers) covers containers.
- MSRV 1.90 (`rust-version`, checked in CI). CI runs `cargo deny`;
  Dependabot updates cargo and Actions weekly.

### Fixed

- Cache hits are counted in `keel_requests_total` and logged in full
  under their vhost and pool; they were missing from metrics and logged to
  `access_unknown.log` without method, URI or client.
- A drained backend without connections is removed at once; workers
  without connections to it kept it `draining`.
- A worker that dies within 10s of starting is restarted after 1s,
  doubling to 30s, per worker index; was a tight loop. Same for the
  control worker. The log line gives the `delay`.
- Load checks what workers use: certificate and key files (failed only in
  workers), cache sizes, `trusted_proxies` CIDRs (invalid ones were
  ignored).

### Removed

- `keel backend add`, which only printed that it is not supported.
- Hidden `--cluster`, `--bootstrap`, `--join`, `--secret` flags.

### Security

- rustls 0.23.46: RUSTSEC-2026-0285 (TLS 1.3 handshake messages accepted
  at the wrong encryption level), RUSTSEC-2026-0346 (secrets in `Debug`
  output) and three more.
- `rustls-pemfile` (unmaintained) replaced by rustls' PEM types;
  `serde_yml` (RUSTSEC-2025-0068) gone with YAML.

---

## [0.25.0] — 2026-10-17

### Added

- [Architecture](docs/architecture.md): the processes of a node, who binds
  and serves which socket, a request's path, how config, health, metrics
  and logs move, and what happens when a process dies, in diagrams.
- **`keel cluster remove <node_id>`** (and `keelctl`): remove another member,
  dead or alive, from any node. The node ID is refused for good: its
  certificate by every peer, and any join under it. See
  [Removing a member](docs/cluster.md#removing-a-member).
- Worker health metrics: `keel_workers`, `keel_workers_configured`,
  `keel_workers_unresponsive` (the control worker pings every worker every
  5s), `keel_worker_restarts_total{reason}`, `keel_start_time_seconds` and
  `keel_metrics_series_dropped_total`. A worker that stops answering is
  logged with its index and pid.
- Grafana dashboards (overview, HTTP, backends, TCP and UDP) and Prometheus
  alerting rules in [`contrib/`](contrib/README.md). The development
  compose stack runs them with Prometheus, Grafana and a little traffic.

### Changed

- Raft timings: heartbeat every 250ms, election after 1–2s without one
  (were 50ms and 150–300ms). A replication call gets the heartbeat interval
  as its deadline, and 50ms did not always fit a peer connection's TLS
  handshake: on a busy node a joining member could fail to catch up.
- Less CPU per proxied request. A worker's proxy runtime no longer uses
  work stealing (one thread, nothing to steal); backend state
  is looked up by address instead of by a string formatted per request; the
  access-log fields are captured only when the access log is on; the
  consistent-hash key is built only for `consistent_hash` pools.
- A request to a pool with no available backend (all unhealthy, ejected or
  drained) gets 503 Service Unavailable instead of 502. 502 stays for a
  backend that was selected and failed. Logged and counted as `no_backend`
  as before.
- Metric series of routes and backends exist from the start, at zero,
  instead of appearing with their first event; `vhost` on request metrics
  is the vhost whose route served the request.

### Fixed

- TCP (L4) listeners held data for the client in a write buffer until the
  connection closed: a client that waits for an answer before closing, such
  as DNS over TCP, timed out. Every chunk is now flushed as it is copied.
- With more than one worker, `/metrics` showed one worker's numbers: every
  worker tried to bind `metrics.address`, one won (`metrics: failed to bind`
  in the others' logs), and counters covered only its share of the traffic.
  Workers now count into shared memory and the endpoint, bound by the
  master and served by the control worker, shows node totals. Counters
  count from the master's start; a crashed or replaced worker no longer
  takes its counts with it. Gauges are merged: connections summed, a
  backend unhealthy or ejected in any worker shows as such, drain state is
  the least drained. See [Metrics](docs/metrics.md#one-endpoint-per-node).
- Started without root on Linux (including the container image run with
  `--user`), only one worker accepted connections: each worker bound the
  listener itself and the others waited for the port forever. The master
  now binds every listener on Linux whether or not it is root, and the
  workers share it. On other platforms workers bind with `SO_REUSEPORT`.
  Pingora's listener warnings (a port in use) are now in the default log.
- Backend weights were ignored: every algorithm gave each backend an equal
  share. `round_robin`, `random` and `consistent_hash` now honour `weight`,
  and `least_connections` balances connections per unit of weight. A weight
  must be 1–1000; 0 or a larger value is a load error.
- A Raft core that stopped with a fatal error left the node serving with a
  control plane that applied nothing; the control worker now exits and the
  master restarts it.
- A `SIGHUP` that arrived while the control worker was still starting was
  logged and dropped; the reload now waits for the node to be ready.
- A node's first version, committed from its own config directory at start,
  was written back to that directory once applied, overwriting edits made
  in the meantime. It is no longer written back: the directory holds it.

---

## [0.24.0] — 2026-09-27

### Changed

- **BREAKING: one process model for one node and many.** A node is always a
  cluster: a single node is a cluster of one, with the same processes,
  commands and stored state as a member of a larger one. The root master
  binds every socket and forks a **control worker** — Raft, the instance
  control socket, `control.remote`, ACME — and the workers. The single-process
  cluster mode is gone. See [Cluster](docs/cluster.md#one-node-or-many).
- **BREAKING:** the control worker runs as `keel.control_user` (default
  `keel-control`), which must exist and differ from `keel.user`. It alone can
  read the state directory — node key, Raft store with both CA keys, ACME
  account and certificates. Workers get the applied config and the ACME
  certificates over their control sockets. See
  [Security](docs/security.md#processes-and-what-each-can-read).
- **BREAKING: `node.yaml` decides how a node starts.** `--cluster`,
  `--bootstrap`, `--join` and `--secret` are refused. A node with no stored
  state and no `cluster.join` starts a cluster of its own; with
  `cluster.join` it only joins. A node alone in its stored cluster whose
  `node.yaml` lists `join` refuses to start instead of ignoring it.
- **BREAKING:** `keel backend drain` is committed through Raft: every node and
  all its workers apply it, and it outlives restarts. It needs a majority.
- The master has no async runtime and reads no input: it writes `SIGHUP` and
  worker restarts to the control worker over a socketpair. A control worker
  that dies is restarted, the control listeners stay bound meanwhile.
- HTTP-01 challenge tokens moved from `acme.storage/challenges` to
  `challenges/` in the runtime directory, readable by the workers.
- The state and config directories belong to `keel.control_user`, mode
  `0700`; directories an earlier version gave to `keel.user` are taken over
  at start. A read-only config directory is served from; writing applied
  versions back to it is skipped with a warning.

### Added

- `cluster.join` in `node.yaml`: members to join through on first start.
- `keel status` and every other local command work on every node; before,
  a cluster node never bound its local socket.
- Control connections cap their request line (64 MiB); `control.remote`
  serves at most 64 connections at once, handshakes included.
- `control.remote.address` or `cluster.addr` on a `listeners:` port is a
  config error.

### Fixed

- A leader reconnected in a busy loop to a member whose peer port was
  closed — stopped, or still joining — and starved its own Raft traffic: a
  refused connection now backs off like any unreachable peer.
- A joiner waited for good when the member it asked could not get the join
  committed; it now asks again after 60 seconds, and the leader gives up on
  the membership change after 30.
- A master that shut down after a new instance had bound the control socket
  path removed the new instance's socket.
- A node restarted from its stored state refused every join with `join
  before the cluster CA is committed`: the replayed CA never reached the
  join listener.

### Known limitations

- A cluster node now runs several workers: until metrics are merged per
  node, `/metrics` shows one worker's view there too, and every worker runs
  its own health checks.

---

## [0.23.0] — 2026-09-25

### Changed

- **ACME follows a reload.** Hosts, issuers and `certificates:` entries added
  by a reload or a pushed version are issued at once, without a restart. A
  vhost switched from its own certificate to `tls.acme` serves the old one
  until the issued one arrives.

### Fixed

- An ACME issuance or renewal rebuilt the TLS certificates from the config
  the node started with: certificates added by a later reload disappeared and
  vhosts it removed came back, until the next reload.

---

## [0.22.0] — 2026-09-25

### Added

- **One ACME account per issuer for the whole cluster.** The account is
  committed to the Raft log when first registered; every node writes it to
  `acme.storage/<issuer>/account.json`, and a new leader uses it instead of
  registering another. See [Cluster mode](docs/acme.md#cluster-mode).
- A relative `acme.issuers.<name>.root_ca` is a file of the config directory
  and travels with a push, like other certificate paths.

### Changed

- **BREAKING:** a relative `root_ca` resolves against the config directory,
  no longer against Keel's working directory.

---

## [0.21.0] — 2026-09-25

### Added

- **Certificates travel with the config.** A relative `tls.cert`, `tls.key`,
  `certificates:` `cert`/`key` or `tls_ca` is a file of the config directory:
  in a cluster the push carries it, and every node reads it from the pushed
  version itself. Absolute paths are read from each node's disk, as before.
  A set that names a relative file it does not hold is refused, naming the
  vhost, certificate entry or listener. See
  [Files the config names](docs/configuration.md#files-the-config-names).

### Changed

- **BREAKING:** a relative certificate or CA path resolves against the config
  directory, no longer against Keel's working directory.
- **BREAKING:** `access_log.dir`, `cache.disk.path` and `acme.storage` must be
  absolute, and `acme.storage` must lie outside the config directory.

### Security

- Everything Keel writes that can hold a private key is `0600` in a `0700`
  directory: the state directory, the Raft store, and private keys a pushed
  version writes into the config directory. Keel takes ownership of a
  directory only when its user does not own it yet, so a group set by an
  administrator afterwards is kept. [Where secrets are stored](docs/security.md#where-secrets-are-stored)
  lists every such path.

---

## [0.20.0] — 2026-09-24

### Added

- **The config directory is replicated, versioned state in a cluster.** Every
  node holds the same `/etc/keel/config/`; a change is a new version, the
  whole file set committed through Raft. Each node builds a version against
  its own node file, applies it, and only then writes it into its config
  directory, so the directory always holds the last version that worked on
  that node; files a version no longer has are deleted. A new version comes
  from `keel config push <dir>`, from `SIGHUP` or `keel config reload` on any
  node, from a node whose files changed while it was stopped, or — for a new
  cluster — from the bootstrap node's files. A push is checked before it is
  committed, a follower forwards it to the leader, and without a reachable
  majority it fails at once, naming how many members answer. See
  [Files and layout](docs/configuration.md#files-and-layout).
- **`keel credentials revoke-all`** (and `keelctl credentials revoke-all`):
  replaces the control CA — on every node of a cluster — so every keelconfig
  issued so far stops working.

### Changed

- **BREAKING:** configuration is two things. The node file,
  `/etc/keel/node.yaml` (`--config`, now the default path), holds only node
  settings: `keel.workers`, `user`, `group`, `control_socket`, `state_dir`,
  `config_dir`, and the `cluster`, `control` and `metrics` sections. The load
  balancer lives in the config directory, `/etc/keel/config/`: `keel.yaml`
  first, then every other `*.yaml` below it in path order. A section in the
  wrong file is a load error that names where it belongs. To migrate a single
  `keel.yaml`, move the node settings into `node.yaml` and the rest into
  `config/keel.yaml`; the examples `node.yaml` and `keel.yaml` show the split.
- **BREAKING:** `include:` and `--conf-dir` are removed: every `*.yaml` in the
  config directory is loaded.
- **BREAKING:** `keel config push` and `keelctl config push` send a file set —
  a directory as it is, or a single file as its `keel.yaml` — and the set
  replaces the current one. keel and keelctl must be the same version.
- **BREAKING:** `control.remote.ca_dir` is refused. The control CA lives in
  `control/` under `keel.state_dir` — the same path as the former default.

---

## [0.19.0] — 2026-09-24

### Added

- **Raft state on disk.** Each node stores its Raft log, vote, committed
  index and latest snapshot in `raft/store.redb` under `keel.state_dir`,
  together with its certificate and key, the cluster CA certificate, and
  `members.yaml`, the last known members. A node with stored state restarts
  from it without `--join`; `--bootstrap` and `--join` are ignored, so a
  restarted bootstrap node keeps its cluster and its CA. A full cluster
  restart recovers the membership and the committed config. See
  [Restarts](docs/cluster.md#restarts).
- **Recovery from lost Raft state.** A store Keel cannot read is moved to
  `raft.corrupt-<time>/` for inspection; the node keeps serving and rejoins
  through the members in `members.yaml` as a learner, promoted once its log
  has caught up. A node whose announced address changed rejoins the same way.
- **`--force-new-cluster`**: after a majority is gone for good, one survivor
  keeps its stored state and becomes the only member. See
  [Forced recovery](docs/cluster.md#forced-recovery).

### Changed

- A join under a member's node ID always removes that member and adds the
  node back as a learner: a joining node has no Raft state, and a voter that
  forgot its votes and log must not count toward a majority.
- Operator credentials work on every node within a second of a new cluster
  forming: the leader publishes the control CA as soon as it leads.

---

## [0.18.0] — 2026-09-24

### Added

- **Any member admits new nodes.** The bootstrap node commits the cluster CA
  to Raft, so every member holds it and issues node certificates to joining
  nodes; a member that is not the leader forwards the membership change to the
  leader. `--join` takes the announced address of any member.

### Changed

- **BREAKING:** `--ca-cert`, `--ca-key`, `cluster.ca_cert` and
  `cluster.ca_key` are refused. Keel always generates the cluster CA.

### Security

- **A peer speaks only for its own node.** A Raft message or stepdown whose
  sender is not the node named by the peer's certificate (`keel-node-<id>`)
  is refused and logged.

---

## [0.17.0] — 2026-09-24

### Added

- **`cluster.advertise`**: the address a node announces to the other nodes,
  separate from the bind address `cluster.addr`, so a node can bind
  `0.0.0.0:7654` and announce `10.0.0.1:7654`. Cluster mode refuses to start
  when the announced address is unspecified (`0.0.0.0`, `::`).
- **Permanent node IDs.** A node generates a random 64-bit ID on first start
  and keeps it in `keel.state_dir` (default `/var/lib/keel`) across restarts,
  reboots and upgrades. A join with a member's ID from another address is
  refused while the member's registered address still answers — the joiner
  holds a copy of its state directory. When the address does not answer, the
  node has moved: the old member is removed and the node joins again as a
  learner at its new address. See [Node identity](docs/cluster.md#node-identity).

### Changed

- **BREAKING:** `cluster.node_id` is not a setting; a config that sets it
  fails to load, naming the option. Unknown keys under `cluster:` are
  refused. A node gets its random ID on its first start with this version.

---

## [0.16.0] — 2026-09-24

### Added

- **End-to-end test suite** in `tests/e2e/`: Keel in Docker containers,
  driven over the control protocol. Covers cluster formation, config push,
  remote control over mTLS, stepdown and its quorum check, and the process
  model (root master, unprivileged workers, worker replacement). Runs on
  pushes to `main`; locally with `cargo test -p keel-e2e --no-fail-fast -- --ignored`.

### Fixed

- **Nodes that join at the same time all become voters.** Raft commits one
  membership change at a time; a join that overlapped another left the second
  node a learner. Joins, promotion to voter and stepdown wait for the change
  in flight to commit, and a failed join is logged.

### Changed

- **BREAKING:** the metrics endpoint default moved from `127.0.0.1:9090` to
  `127.0.0.1:10790`. Port 9090 is Prometheus's own default, so a Keel node on
  the same host as a Prometheus server collided with it. 10790 sits next to the
  remote control port (10789) and outside the 9100-9999 exporter range, so both
  Keel-owned ports are adjacent and neither clashes with a common exporter.
  Configs that set `metrics.address` explicitly are unaffected. Configs that
  omit it move to the new port: update the scrape target, and the published
  container port if you map it (`EXPOSE` and the compose mapping changed to
  match).

---

## [0.15.2] — 2026-09-13

### Fixed

- **A joining cluster node was never promoted to voter.** The handshake
  deadline added in 0.15.0 wrapped the whole join exchange, including the
  promotion that waits for the new learner's log to catch up — so any catch-up
  longer than 10s left the node a permanent learner. The bootstrap node stayed
  the only voter and a three-node cluster ran on quorum 1 of 1, losing config
  writes if that node died. The deadline now covers only the unauthenticated
  read.
- Documentation contradictions from 0.15.0: the PROXY protocol section of
  [virtual-hosts.md](docs/virtual-hosts.md) still said the option was
  unavailable on `tls: true` listeners, and the 0.15.0 entry below claimed no
  ALPN was offered while the same release began advertising h2.
- `keel.udp_max_flows` is documented as what it is: a per-listener cap read at
  startup, so a worker's ceiling is that value times the number of `udp_pool`
  listeners, and changing it needs a restart like the other UDP settings.

- The cluster handshake budget was applied once per step, so an
  unauthenticated peer could hold a slot for twice the stated 10s. One
  deadline now covers the whole pre-authentication phase.
- A UDP datagram refused by `udp_max_flows` recorded a metric but wrote no
  access-log entry, unlike every other drop path.
- The PROXY protocol digest handling was duplicated between the plain and TLS
  listeners, where a fix to one could silently miss the other.
- Release notes claimed FreeBSD binaries were not provided, in the same page
  that lists the FreeBSD tarball.

---

## [0.15.1] — 2026-09-13

### Fixed

- **The tiered cache reported a purge the eviction manager could not trust.**
  Two tiers were collapsed with "purged if either was", so an entry one tier
  had only marked stale was reported as removed — and the manager stops
  tracking what it is told was purged. `Expired` now outranks `Purged`, and
  `expire` is implemented rather than inherited, because the inherited one
  deletes from both tiers and loses the body a revalidation would reuse.
- **A failed disk-cache delete left an untracked file.** The key was dropped
  from the eviction manager before the file was unlinked, so an unlink error
  left a file nothing tracked and nothing would ever evict. The entry leaves
  the manager only once its file is gone, and an IO error is reported as an
  error rather than as "not found".

---

## [0.15.0] — 2026-09-13

### Added

- **PROXY protocol on `tls: true` listeners.** The header is read before the
  TLS handshake, so Keel behind an NLB or another proxy learns the real client
  address on HTTPS listeners too. Previously the combination was refused at
  load, because pingora completed the handshake before Keel saw the
  connection; pingora 0.9's pre-TLS callback is what makes it possible. Such
  listeners get their own proxy service, so a TLS listener without
  `proxy_protocol` still never demands a header.
- **HTTP/2 on TLS listeners.** The listeners advertise `h2` by ALPN, so an
  h2-capable client no longer falls back to HTTP/1.1 over HTTPS. They offered
  no ALPN at all before, on either TLS backend.
- **FreeBSD binaries again.** `x86_64-unknown-freebsd` builds now that pingora
  0.9 moved `nix` 0.24 → 0.31; the old pin did not compile against modern
  libc's FreeBSD kevent ABI. Releases carry a FreeBSD keel binary alongside
  the Linux ones, best-effort at first: the leg is `continue-on-error`, since
  the target has no CI coverage beyond the build itself.

### Changed

- **Proxy listeners terminate TLS with rustls.** Pingora 0.9's rustls backend
  takes a certificate resolver, so per-handshake SNI selection and hot-swap
  now work there; that hook was missing in 0.8, which is the only reason these
  listeners used OpenSSL. OpenSSL is no longer in the TLS data path — Keel
  still uses it for X509 parsing (ACME certificate dates, the `tls` health
  probe, control-plane client CNs), so builds still need it. The certificate
  store keeps one rustls view instead of two: a key rustls cannot use is now
  rejected at load rather than silently served to proxy listeners only. TLS
  1.2 stays the floor, as before; ALPN advertises h2, which these listeners
  did not do on either backend until this release (see above).
- **Pingora 0.8.1 → 0.9.0.** Keel's cache storage backends follow the new
  `Storage` API: `purge` takes a `PurgeTarget` and reports a `PurgeOutcome`
  instead of a bool, and the eviction manager tracks `CacheEntryKey` rather
  than `CompactCacheKey`. `CacheKey::new` lost its namespace parameter, so
  Keel now frames the host and path into the primary key itself
  (length-prefixed, so `ex.com` + `/a/b` cannot collide with `ex.com/a` +
  `/b`).
- **Disk cache entries written by earlier versions are unreachable** after
  this upgrade, because the cache key is computed differently. They are never
  read and nothing deletes them, since the eviction manager's state lives in
  memory: clear `cache.disk.path` when upgrading. The memory tier is
  per-process and unaffected.
- Upstream behaviour inherited from pingora 0.9: hop-by-hop and
  Connection-nominated headers are stripped from upstream requests by
  default, HTTP/2 server limits are bounded rather than unbounded, and
  stricter request-target and header validation applies. See pingora's
  0.9.0 release notes.
- Minimum supported Rust is now 1.85 (1.88 for some pingora crates).

### Fixed

- **HTTP/2 requests could not be routed to a vhost.** The name arrives in
  `:authority` on h2, and every site that resolved it read the `Host` header
  alone, so such requests fell through to the wildcard vhost — a 502 where
  none is configured. Routing, the vhost label, the cache rule lookup and the
  cache key all consider the authority now.
- **Cached entries did not distinguish http from https.** A vhost served on
  both ports shared them, so an origin answering by `X-Forwarded-Proto` could
  have its http response served to https clients. The scheme is part of the
  cache key.
- **`Forwarded` header values were not quoted.** An IPv6 client produced
  `for=2001:db8::1`, which RFC 7239 requires bracketed and quoted, and the
  `host` parameter carried the client's Host verbatim — so a Host of
  `x;for=1.2.3.4` could add parameters to a header the backend trusts.
- **`RUST_LOG` could not raise Keel's own log level.** A `keel=info`
  directive was appended after reading the variable and won, making every
  `debug!` in Keel unreachable. `RUST_LOG` now governs when set.
- **Unauthenticated handshakes had no deadline.** A peer that connected to the
  cluster port or the remote-control listener and sent nothing held the
  connection indefinitely. Each pre-authentication step is bounded now (10s
  cluster, 5s control); established peer sessions are unaffected.
- **The UDP flow table had no limit.** Each flow costs an upstream socket and
  a task, so a flood from spoofed source addresses could exhaust a worker's
  descriptors, which its HTTP and TCP listeners share. `keel.udp_max_flows`
  (default 8192) bounds it; refusals count in
  `keel_udp_errors_total{reason="flow_limit"}`.

---

## [0.14.0] — 2026-09-13

Two features are withdrawn for now. Both may return; see the removal commits
for the code.

### Removed

- **API gateway rules — BREAKING.** `rate_limit`, `headers`, `rewrite`, and
  `auth.jwt` on vhosts and routes are gone, together with the
  `keel_rate_limited_total` and `keel_auth_failures_total` metrics and
  `docs/gateway.md`. Remove those keys from your
  config before upgrading: they are unknown keys now, and Keel ignores unknown
  keys rather than rejecting them, so a config that still carries them loads
  and simply stops rate-limiting and authenticating. Until they return, put
  rate limiting and authentication in front of Keel or in the backend.
- **ACME DNS-01 and wildcard issuance — BREAKING.**
  `acme.issuers.<name>.challenge` and `.dns` (RFC 2136 dynamic update with
  TSIG) are gone; HTTP-01 is the only challenge. A wildcard vhost with
  `tls.acme` is now rejected at load, since HTTP-01 cannot issue wildcards.
  Wildcard vhost routing and wildcard SNI certificate selection are
  unchanged: supply the certificate yourself with `tls.cert`/`tls.key`, or a
  `certificates:` entry pointing at your own files. A leftover `challenge:` or
  `dns:` key on an issuer is likewise ignored, and that issuer falls back to
  HTTP-01 — which needs port 80 to reach Keel for every host it issues.

---

## [0.13.3] — 2026-09-11

### Fixed

- **The HTTP cache stored responses the origin marked `private` or
  `no-store`, together with their `Set-Cookie`.** With `ttl` set, the
  fallback TTL replaced every "not cacheable" verdict rather than only "the
  origin sent no freshness", so the first visitor's page and session cookie
  were served from cache to every later visitor. Reachable where a
  `host: "*"` vhost had a cache rule with `ttl`, as in `keel-dev.yaml`. The
  fallback now applies only when the origin gives no freshness and does not
  forbid storing, and never to requests carrying `Authorization` or
  `Cookie`. Responses with `Set-Cookie` or `Vary: *` are never stored,
  requests with `Authorization` follow RFC 9111 §3.5, and `Vary` is
  honoured.
- **Cache rules on named vhosts never took effect.** The rule was looked up
  before the request's vhost was resolved, so only `host: "*"` rules
  matched and named vhosts never sent `X-Cache`. Rules are now resolved
  from the Host header. Deployments with cache rules on named vhosts start
  caching after this upgrade; check those rules against the evaluation
  order in [docs/caching.md](docs/caching.md).
- **`forwarded_headers: off` let any client end its own request with a
  panic** by sending `X-Forwarded-For` or another forwarding header. The
  headers are now removed without desynchronising pingora's header case
  map.
- **A JWT with an HS* signature of the wrong length panicked the request**
  instead of being refused with 401.
- **PROXY protocol listeners waited indefinitely for the header.** A peer
  now has 5 seconds to send it; HTTP and TCP listeners both apply the
  limit.
- The remote-control audit log truncated a client-certificate CN at the
  first interior NUL byte.

---

## [0.13.2] — 2026-09-10

### Fixed

- **`keel backend drain --wait` could report completion on missing data.**
  Summing connections over the workers that answered gives zero when none
  answer, which the wait loop read as "drained". It now distinguishes unknown
  from zero and keeps waiting.
- **A drain that reached only some workers reported success.** The command now
  reports how many workers applied it and warns when that is not all of them;
  the ones that missed it keep sending new connections to the backend.
- **`keel backend list` failed if any single worker rejected the pool**, which
  a worker still on the pre-reload config legitimately does. Only a pool no
  worker knows is reported missing.
- **A compromised worker could hijack the master's control socket.** It sat in
  the directory handed to `keel.user` so the workers could create their own
  sockets, and directory write permission allows unlinking. That directory is
  root-owned now, with a `workers/` subdirectory for the worker-created
  sockets.
- **A restarted worker inherited the master's listening sockets**, letting it
  accept operator commands and keeping the remote-control port bound if the
  master died. The child closes them after the fork.
- **A worker restarted after a config reload came back on the startup
  config.** The master forks replacements from the config it holds and only
  forwarded `SIGHUP` without re-reading it, so a worker that crashed after a
  reload silently diverged from its siblings. The master now re-reads on
  `SIGHUP` and keeps the previous config if the new one fails to load.
- **A config reload no longer resolves DNS.** Backends are matched on the
  address as written in the config, which the drain table now records, instead
  of resolving each one again on the reload task — that put a blocking
  `getaddrinfo` per backend on an async runtime thread.

### Changed

- `control.remote.address` must be a literal `ip:port`. A hostname would be
  resolved through tokio's blocking pool, adding a thread to the process that
  forks workers.

---

## [0.13.1] — 2026-09-10

### Fixed

- **Control commands now cover the whole instance, not one worker.** Every
  forked worker bound `keel.control_socket` and the last one to start owned
  it, so `keel status` reported a single worker's connection counts, health
  and uptime, `keel backend drain` left the other workers sending new traffic
  to the backend, and `keel config reload` reloaded one worker. The master
  now owns the control socket and the `control.remote` mTLS listener and fans
  each command out to every worker over a per-worker socket
  (`worker-<index>.sock`), merging the answers: connections are summed, health
  is the worst any worker reports, drain state the least-drained. `config
  reload` signals the master, which forwards `SIGHUP` to all workers.
- **Drain survives a worker restart.** The master re-applies its drains to any
  worker it replaces, instead of the replacement rebuilding its pools from
  config and putting a draining backend back into rotation.
- **`control.remote` with more than one worker.** Every worker tried to bind
  the same TCP port; all but one failed with `control: remote listener failed`.
  Only the master binds it now.
- **A config reload drained every backend in a pool whose backends are
  configured as hostnames.** `sync_from_config` compared the raw config
  strings (`backend1:80`) against the drain table, which is keyed by the
  addresses resolved at startup (`10.0.0.2:80`), so every backend looked
  removed: `SIGHUP` moved the whole pool to `draining` and the instance
  answered 502 until restarted. Config addresses are now resolved the same way
  before comparing, and a pool with an address that cannot be resolved is left
  untouched rather than drained.
- **The dev stack could not start.** `keel-dev.yaml` set `keel.user: root`,
  which the privilege-drop sanity check rejects, so both workers exited
  immediately on `docker compose up`. It now runs as `nobody`/`nogroup`, and
  the master creates and chowns the access-log directory alongside the other
  runtime directories so unprivileged workers can write to it.

---

## [0.13.0] — 2026-09-09

### Added

- **JWT authentication** (`auth.jwt` on vhosts and routes): HS256/384/512
  with a shared secret or RS256/384/512 and ES256/384 with a public key
  PEM; `exp` required, `nbf`, `issuer`, and `audience` checked; 401 with a
  `WWW-Authenticate` challenge naming the reason; verified claims copied to
  request headers (`claim_headers`) after stripping client-supplied values.
  `keel_auth_failures_total{vhost,reason}`.

---

## [0.12.0] — 2026-09-09

### Added

- **Gateway rules** on vhosts and routes (`docs/gateway.md`): `rate_limit`
  (token bucket per client IP, 429 with `Retry-After`,
  `keel_rate_limited_total`), `headers` (`set`/`remove` on request and
  response), and `rewrite` (`strip_prefix`, `add_prefix`). A route's block
  overrides the vhost's per field. Buckets are per worker process.

---

## [0.11.0] — 2026-09-09

### Added

- **PROXY Protocol** (`proxy_protocol: true` on a listener): v1 and v2
  headers are read ahead of everything else and the address they carry
  becomes the client address for forwarded headers, access logs, hashing,
  and passive health. Plain HTTP, `tcp_pool` (all TLS modes), and `udp_pool`
  (per datagram) listeners. Connections and datagrams without a valid header
  are rejected and counted in `keel_proxy_protocol_errors_total`. Not
  available on `tls: true` HTTP listeners, where Pingora's handshake runs
  before Keel sees the bytes.

---

## [0.10.0] — 2026-09-09

### Added

- **DNS-01 challenge and wildcard certificates.** An issuer with
  `challenge: dns-01` publishes `_acme-challenge` TXT records through RFC
  2136 dynamic updates with TSIG (`dns: { type: rfc2136, … }`), which BIND,
  Knot, PowerDNS, and most enterprise DNS accept without a vendor API. Keel
  confirms the record is visible on the primary before the CA is told to
  validate and removes it afterwards. Wildcard vhosts and `certificates:`
  entries are accepted on such issuers.
- **Wildcard vhosts.** `host: "*.example.com"` now matches one label below
  it (`api.example.com`, not `a.b.example.com`) for routing, cache rules,
  access-log labels, and certificate selection by SNI, in the order exact →
  wildcard → `"*"`. Previously such a host only matched the literal string.
- **`keel --version` and `keelctl --version`.**

---

## [0.9.0] — 2026-09-09

### Added

- **Control CA replicated through Raft.** The leader publishes its control
  CA; every node, including late joiners, installs it into `ca_dir` and
  re-keys its remote listener without restart. One keelconfig works against
  every node and `keel credentials create` works on any node.

### Fixed

- **Runtime directories are prepared before the privilege drop.** The root
  process now creates the control-socket, control-CA, and ACME directories
  and assigns them to `keel.user`; the remote control listener could not
  create `/var/lib/keel/control` after the drop and never started.
- **Cluster mode drops privileges.** A cluster node started as root stayed
  root for its whole life: cluster mode bypasses the master/worker model, and
  nothing dropped. It now binds its listeners and ICMP sockets as root,
  drops to `keel.user`, and starts everything else unprivileged, the same
  outcome as standalone workers.

---

## [0.8.0] — 2026-09-09

### Added

- **TCP TLS termination and re-encryption** — `tls_mode: terminate |
  reencrypt` on `tcp_pool` listeners. Keel serves a certificate from its
  store (a `certificates:` entry or a vhost with `tls`), selected by SNI with
  `tls_host` as the fallback for clients that send none; `reencrypt` opens a
  new TLS connection to the backend, verified only with `tls_verify: true`
  (system roots plus `tls_ca`). `certificates:` entries accept `cert`/`key`
  paths for bring-your-own certificates. TCP access log entries gain
  `tls`, `tls_sni`, `tls_version`, `tls_cipher`; new error values
  `tls_handshake` and `upstream_tls`. A client that closes without TLS
  close_notify is logged as a normal end.

### Changed

- **`proxy_protocol: true` is a startup error.** The option was accepted and
  ignored; a listener behind a load balancer sending PROXY Protocol logged
  and forwarded the load balancer's address as the client's. The field stays
  reserved for the implementation.

---

## [0.7.0] — 2026-09-09

### Added

- **Health checks reworked** (`docs/health-checks.md`). New probes: `udp`
  (ICMP port-unreachable detection), `dns` (one A/AAAA query over UDP or
  TCP, healthy on NOERROR, optional expected address), `ntp` (client
  request, kiss-o'-death detected), `icmp` (echo request over ICMP datagram
  sockets, opened by the root master and inherited by the workers; host
  liveness only), `tls` (handshake without chain verification, optional
  `min_days_valid` certificate-expiry check). `http` gains `host`, `tls`,
  `expect_status`, and `expect_body`. `port` overrides the probed port for
  every type. Rounds are jittered ±10% and the first round runs within a
  second of startup. `keel status` shows a health column and the reason for
  the last failed probe. `least_connections` pools now honor health checks
  (they were previously unchecked). Health state is owned by Keel rather than
  Pingora's private table.
- **Passive detection** (`pools.<name>.passive`, on by default): a backend
  whose upstream connections or UDP replies fail 5 times in a row is
  ejected for 30s, then re-admitted; the last available backend of a pool
  is never ejected. Shown as `ejected` in `keel status`; metrics
  `keel_backend_ejected`, `keel_backend_ejections_total`.

### Changed

- **`health_check` is validated strictly.** A field that does not belong to
  the chosen `type` (for example `path` on `tcp`), an unknown `type`, a
  malformed duration, or a zero threshold is a startup error. Previously
  such fields were ignored and malformed durations fell back to defaults.

---

## [0.6.0] — 2026-09-09

### Added

- **UDP (L4) load balancing** — `udp_pool` on a listener forwards datagrams
  to an ordinary pool. One flow per client `ip:port`, pinned to a backend
  until idle for `keel.udp_flow_timeout_seconds` (default 30). Flows share
  backend drain and `keel_active_connections` with HTTP and TCP. Metrics
  `keel_udp_flows_total`, `keel_udp_packets_in_total` /
  `keel_udp_packets_out_total`, `keel_udp_bytes_in_total` /
  `keel_udp_bytes_out_total`, `keel_udp_errors_total`; one access log entry
  per flow in `access_udp_<pool>.log`. Each worker owns one socket of an
  `SO_REUSEPORT` group, so flows stay on one worker. See
  `docs/udp-proxying.md`.
- **TCP (L4) metrics**: `keel_tcp_connections_total`,
  `keel_tcp_bytes_in_total` / `keel_tcp_bytes_out_total` (per pool and
  backend), and `keel_tcp_errors_total` (per pool and reason).
- **Metrics reference** — `docs/metrics.md` lists every exposed metric with
  labels, types, and example queries.

### Fixed

- **Listeners are bound by the root master before the privilege drop.**
  Workers used to bind after dropping to `keel.user`, so ports below 1024
  only worked with `CAP_NET_BIND_SERVICE` or when started non-root, contrary
  to the documentation. On Linux the master now binds every TCP and UDP
  listener before forking; workers inherit the sockets and pass the TCP ones
  to Pingora over a private Unix socket in the control-socket directory
  (`upgrade-<index>.sock`). A replacement worker reuses the index, and
  therefore the UDP socket, of the worker it replaces. The master also
  creates the control-socket directory and assigns it to `keel.user`, so the
  root-owned default in the container image no longer breaks the control
  socket. Unprivileged runs are unchanged.
- **Dockerfile copies the workspace crates.** The builder stage predated the
  `keel-control` / `keelctl` workspace split and failed on the missing
  members.
- **`keel_backend_healthy` is now emitted.** Health-check state transitions
  set the gauge (and log the transition per pool and backend); the metric
  was registered but never updated.

---

## [0.5.0] — 2026-07-06

### Added

- **keelctl — remote control over mTLS.** A dedicated CLI for controlling a
  Keel node or cluster from a workstation or CI job, with binaries for Linux
  (x86_64/arm64, static), macOS (arm64/x86_64), and FreeBSD (x86_64). Same
  commands and output as the on-node `keel` CLI: `status`, `backend
  list/drain --wait`, `config reload/push`, `cluster status/stepdown`.
- **`control.remote` listener.** TCP control endpoint over mandatory mTLS:
  clients must present a certificate signed by the node's control CA, with
  an optional `allow:` source-CIDR restriction. Every remote command is
  audit-logged as `operator@address command`; the local Unix socket is
  unchanged.
- **`keel credentials create <name> --endpoint <host:port>`** issues an
  operator client certificate from the control CA (generated on first use in
  `control.remote.ca_dir`) and prints a **keelconfig** — endpoint, CA cert,
  client cert, and key in one YAML file, kubeconfig-style. keelctl resolves
  it via `--config`, `$KEEL_CONFIG`, `./keelconfig`, or `~/.keel/config`.
- In cluster mode every node with `control.remote` listens; cluster writes
  are forwarded to the leader internally. Nodes have independent control CAs
  today — share `ca_dir` across nodes for a single cluster-wide keelconfig.
  Control-CA replication via Raft is planned.

### Changed

- The repository is a Cargo workspace: `keel` (root), `keel-control` (shared
  protocol), and `keelctl`.

---

## [0.4.0] — 2026-07-06

### Added

- **TCP (L4) passthrough proxying.** A listener with `tcp_pool: <name>` splices
  raw TCP to a backend pool without inspecting the stream — TLS, if used, is
  end-to-end between client and backend. Pool algorithms, weights, health
  checks, drain (with live connection tracking), and `keel status` all apply
  to TCP connections. One NDJSON access log entry per connection in
  `access_tcp_<pool>.log`. TLS termination and re-encryption at L4 are
  planned.
- **Default vhost action.** `default_action` on a vhost answers requests
  without a backend pool: `redirect: <url>` (301, path + query appended
  unless `preserve_path: false`) or `status:` + `body:` (static response).
  Covers bare-IP redirect, unknown-host 404, and maintenance pages. On a
  wildcard vhost the action fires only for hosts no exact vhost matches.
- **`keel.grace_period_seconds`** (default `10`): how long in-flight requests
  may finish on graceful shutdown before the process exits.

### Fixed

- **SIGTERM and SIGINT trigger graceful shutdown.** The master stops and
  reaps its workers on `SIGTERM`/`SIGINT`/`SIGQUIT`, and the shutdown grace
  period defaults to 10 seconds. `docker stop`, `systemd stop`, and
  Kubernetes pod termination now stop Keel cleanly within their default
  timeouts. (The master previously died on SIGTERM's default action, leaving
  workers running; workers then slept 300 seconds before exiting.)

---

## [0.3.0] — 2026-07-06

### Added

- **HTTP-01 challenge tokens replicate through Raft in cluster mode.** The
  leader commits each token to the Raft log and confirms every node holds it
  before telling the CA to validate, so validation requests — which may come
  from multiple vantage points and land on any node — are answered wherever
  they arrive. Port 80 for the domain may reach any cluster node during
  issuance. Tokens are retracted cluster-wide when the order completes.

---

## [0.2.0-alpha] — 2026-07-03

### Added

- **ACME certificates replicate through Raft in cluster mode.** Only the
  leader talks to the CA. Issued and renewed certificates are committed to
  the Raft log; every node — including late joiners, via snapshot — writes
  them to its own storage and hot-swaps them. Disk and Raft state reconcile
  continuously: per hostname, the valid certificate with the most remaining
  lifetime is the source of truth. A full-cluster restart recovers
  certificates from disk without re-issuing.
- **Top-level `certificates:` section** for standalone certs — hostnames Keel
  obtains certificates for without terminating TLS itself (TCP /
  TLS-passthrough backends). Mergeable from conf.d files like vhosts, so
  teams declare cert needs next to their pools.

### Changed

- **BREAKING: ACME config is organized as named issuers.** Each entry under
  `acme.issuers.<name>` defines a CA relationship: directory URL, account
  contact, optional trust root. `tls.acme` takes `true` (the issuer named
  `default`) or an issuer name, so different vhosts can use different CAs —
  a public CA, its staging directory, an internal CA — side by side. One
  ACME account per issuer, stored under `storage/<issuer>/account.json`.
  The flat `acme: { email, directory, root_ca, domains }` form is not
  accepted; `domains` is covered by the `certificates:` section.
- **BREAKING: the renewal threshold is `acme.renew_before`, default `30%`.**
  A percentage renews when less than that share of the certificate's total
  lifetime remains — correct for both 90-day and short-lived (6-day)
  certificates. An absolute form (`20d`) is also accepted. Per-issuer
  override available.

---

## [0.1.0-alpha] — 2026-07-03

First tagged alpha.

### Added

- **Automatic TLS via ACME (HTTP-01).** `tls: { acme: true }` on a vhost
  obtains and renews certificates automatically: HTTP-01 challenge, renewal
  30 days before expiry, hot-swap without restart. Global `acme:` block for
  account email, directory URL (default
  `https://acme-v02.api.letsencrypt.org/directory`), and storage.
  `acme.domains` issues standalone cert files for hostnames Keel fronts as
  TCP/TLS-passthrough — Keel answers the challenge, backends consume the
  files. ACME vhosts redirect HTTP→HTTPS implicitly (challenge path exempt).
- **`keel cluster stepdown [--force]`** — gracefully remove the local node from
  the cluster. Hands leadership over if the node is the leader, commits the
  removal to the Raft log so all remaining nodes accept it, and refuses
  (without `--force`) when the remaining voters would lose quorum.
- **Automatic voter promotion.** Joining nodes start as learners and are
  promoted to voters by the leader once their log catches up, so the
  documented quorum model (3 nodes = 2 of 3, etc.) holds. `keel cluster
  status` shows each member's Raft role (`voter` / `learner`).
- **Release pipeline.** Version tags build fully static binaries (Linux
  x86_64/arm64 MUSL), publish a multi-arch `FROM scratch` container to
  `ghcr.io/allmend/keel`, and create a GitHub Release with checksums. New
  `vendored-openssl` cargo feature for static builds. FreeBSD binaries are
  not included — a build dependency does not currently compile for FreeBSD.
- **LICENSE file** (Apache-2.0, matching the Cargo.toml declaration).

### Fixed

- **Replication of Raft membership entries.** The peer RPC envelope is
  externally tagged; membership entries with integer map keys serialize
  correctly. (Internally-tagged envelopes fail with
  `invalid type: string "1", expected u64`.)
- **Cluster join retries with exponential backoff** (1s doubling to 30s,
  indefinitely), so nodes can be started in any order. Errors that retrying
  cannot fix — wrong secret, protocol mismatch, explicit rejection — are
  fatal and terminate the process so supervisors notice. The join responder
  sends a sealed rejection on decrypt failure, so a wrong secret is detected
  deterministically rather than surfacing as a connection error.

### Security

- **The `Host` header is never used as a filesystem or metrics key.**
  Requests map to a bounded, operator-configured vhost label for access-log
  filenames and metrics labels. This closes path traversal via crafted
  `Host` values, file-descriptor/inode exhaustion through unbounded log
  files, and metric cardinality explosion.
- **The cluster join exchange is encrypted.** Both directions are
  AEAD-encrypted with a key derived from the shared secret; the secret
  itself is never transmitted. The response carries the new node's private
  key and the cluster CA, so it must never travel in cleartext.
- **Cluster mode requires a non-empty shared secret.** Keel refuses to start
  bootstrap or join without one; an open join listener would hand a cluster
  identity to any peer that can reach the port.
- **Control socket permissions restricted** to `0660` (dir `0750`).
- **Fail-closed privilege drop** — workers drop supplementary groups, gid,
  then uid, and abort rather than continue as root on failure.
- **Minimum TLS 1.2** enforced on proxy listeners.
- **Metrics endpoint defaults to `127.0.0.1`** and serves only `GET /metrics`.
- **Length-prefixed cluster reads are capped** before allocation (DoS guard).
- **Corrupt Raft snapshots surface as errors** rather than resetting cluster
  state.

### Changed

- **BREAKING:** cluster mode requires `cluster.secret` (or `--secret`). Use a
  high-entropy token, e.g. `openssl rand -hex 32`.
- **BREAKING:** the metrics endpoint default is `127.0.0.1:9090`. Set
  `metrics.address: 0.0.0.0:9090` for remote scrape, and firewall the port.

---

## 0.1.0 — 2026-05-15

Initial public release. Pre-alpha — core functionality is working but the project
is young. Expect rough edges, breaking config changes between minor versions, and
missing features listed under Known Limitations below.

### Added

**Proxy & routing**
- HTTP/1.1 and HTTP/2 reverse proxy
- Virtual host routing — SNI-based TLS cert selection + Host header matching
- Wildcard vhost support (`host: "*"`)
- Path-based routing within a vhost (`routes:` with prefix matching)

**Load balancing**
- Round robin (weighted)
- Consistent hashing (Ketama)
- Least connections
- Per-backend weights

**TLS**
- TLS termination with per-vhost certificates
- SNI-based certificate selection via hot-swappable cert store
- HTTP → HTTPS redirect per vhost (`redirect_http: true`)
- mTLS for cluster peer communication

**Reliability**
- Health checks — TCP and HTTP, configurable interval/timeout/thresholds
- Backend drain state machine — graceful removal with live connection tracking
- `keel backend drain --wait` streams connection count until drain completes
- Backends transition through `Active → Draining → Removed`

**Operations**
- Config hot reload — SIGHUP or `keel config reload`, no connection drops
- TLS certificate hot-swap on reload
- conf.d config splitting — `include:` globs or `--conf-dir`, alphabetical merge
- PROXY Protocol inbound — real client IP when behind an upstream LB (v1 and v2)
- Forwarded headers — `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`, RFC 7239 `Forwarded`

**Caching**
- Two-tier HTTP cache: in-memory L1 (LRU) + disk L2 (sharded, atomic writes, LRU)
- Cache rules per vhost and per route: TTL override, status filter, content-type filter
- RFC-compliant `Cache-Control` / `ETag` / `Vary` handling
- `X-Cache: HIT` / `X-Cache: MISS` response header

**Observability**
- Prometheus-format metrics endpoint (`GET /metrics` on configurable port, default 9090)
- Per-request metrics: method, status, latency, bytes, backend selected
- NDJSON access logs, one file per vhost in `/var/log/keel/`
- Separate error log per vhost for upstream failures
- Structured app logs to stderr

**Clustering**
- Raft consensus — strong consistency for config changes
- Shared-secret bootstrap: auto-generated cluster CA, node certs issued on join
- Bring-your-own CA bootstrap for existing PKI
- Config replication: `keel config push keel.yaml` commits to Raft, applies on all nodes
- Distributed drain: drain commands flow through Raft log, applied atomically cluster-wide
- `keel cluster status` — membership, role, term, leader, last committed index
- AP operation (traffic always flows) with CP writes (config changes require quorum)
- 2-node leader-follower mode: follower never auto-promotes, cluster goes read-only on leader loss

**CLI**
- `keel status` — uptime, pool summary
- `keel backend list --pool <name>` — backend addresses, states, connection counts
- `keel backend drain <addr> [--wait]` — initiate drain, optionally stream live status
- `keel config reload` — trigger hot reload
- `keel config push <file>` — push config to cluster
- `keel cluster status` — cluster health

**Distribution**
- Single binary, mode determined by flags
- Multi-stage Dockerfile
- Docker Compose stack with three test backends

### Known Limitations

- **Zero-downtime binary upgrade not implemented.** Upgrading Keel requires a
  brief restart. Zero-downtime upgrade via USR2 + fd passing is planned.

- **ACME / automatic TLS not implemented.** Certificates must be provisioned manually
  and placed on disk. ACME (HTTP-01) support is planned for a future release.

- **API gateway features not implemented.** Rate limiting, authentication, and request
  transformation are on the roadmap but not in scope for v0.1.

- **UDP load balancing not implemented.** HTTP/TCP only for v0.1. UDP requires a
  separate code path and is planned post-v1.

- **Raft log is in-memory only.** The cluster re-forms from config on restart.
  Disk-persistent log storage is planned for a future release.

- **Container image is not fully static.** The image has a dynamic OpenSSL
  dependency. A fully static MUSL build (`FROM scratch`) is planned.

- **No integration test suite.** Unit tests cover config parsing. End-to-end tests
  for drain, clustering, and cache behaviour are on the roadmap.

- **Default vhost action not implemented.** A wildcard `host: "*"` vhost currently
  requires a `pool`. Redirect-to-URL and static-response actions without a backend
  pool are planned.

---

[Unreleased]: https://github.com/allmend/keel/compare/v0.28.1...HEAD
[0.28.1]: https://github.com/allmend/keel/compare/v0.28.0...v0.28.1
[0.28.0]: https://github.com/allmend/keel/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/allmend/keel/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/allmend/keel/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/allmend/keel/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/allmend/keel/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/allmend/keel/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/allmend/keel/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/allmend/keel/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/allmend/keel/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/allmend/keel/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/allmend/keel/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/allmend/keel/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/allmend/keel/compare/v0.15.2...v0.16.0
[0.15.2]: https://github.com/allmend/keel/compare/v0.15.1...v0.15.2
[0.15.1]: https://github.com/allmend/keel/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/allmend/keel/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/allmend/keel/compare/v0.13.3...v0.14.0
[0.13.3]: https://github.com/allmend/keel/compare/v0.13.2...v0.13.3
[0.13.2]: https://github.com/allmend/keel/compare/v0.13.1...v0.13.2
[0.13.1]: https://github.com/allmend/keel/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/allmend/keel/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/allmend/keel/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/allmend/keel/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/allmend/keel/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/allmend/keel/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/allmend/keel/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/allmend/keel/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/allmend/keel/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/allmend/keel/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/allmend/keel/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/allmend/keel/compare/v0.2.0-alpha...v0.3.0
[0.2.0-alpha]: https://github.com/allmend/keel/compare/v0.1.0-alpha...v0.2.0-alpha
[0.1.0-alpha]: https://github.com/allmend/keel/releases/tag/v0.1.0-alpha
