# ePDG pair packaging

An active/standby pair of ePDG hosts (or, with `mode: dual-active`, a pair where both serve: see
[Dual-active (buckets)](#dual-active-buckets)): a VectorCore ePDG and its AAA, both in Docker, on two VMs. One node is active:
it holds the floating service addresses, the route that needs one of them as its source, and runs the two containers.
The other holds none of it. `easycore-ha` is the controller on each node (package `ha` of this module, with `epdg` as
its network part and `filedata` as its data part). All addresses below are documentation addresses.

## Files

| File | What it does | Install as |
| --- | --- | --- |
| `easycore-ha` | The static binary (`make epdg-dist`). | `/usr/local/bin/easycore-ha` |
| `easycore-ha.service` | The controller. `Type=notify`, `WatchdogSec=10s`, `Restart=always`; runs only where `/etc/epdg/node.yaml` exists. Stopping it changes nothing on the host. | `/etc/systemd/system/` |
| `epdg-ha-active.target` | Pulls in the two services. `ConditionPathExists=/run/epdg/ha/active`: nothing starts on a node that is not active. | `/etc/systemd/system/` |
| `epdgha.slice` | The cgroup every container lives in. The kill works on it. | `/etc/systemd/system/` |
| `epdg-aaa.service`, `epdg-main.service` | One compose service each, in the foreground (`docker compose up --no-deps`: a container whose settings changed is re-created, so none outlives a change of restart policy or slice), `Restart=on-failure`, wanted only by the target. `ExecStop` is `docker compose stop -t 15`, used by a release. | `/etc/systemd/system/` |
| `easycore-epdg.env.example` | `EPDG_PROJECT`, `EPDG_COMPOSE`, `EPDG_COMPOSE_HA` and `EPDG_COMPOSE_AA`, read by the services. The same file in both pair modes. | `/etc/default/easycore-epdg` |
| `compose.ha.yml` | The compose override: `restart: "no"`, `cgroup_parent: epdgha.slice`, and the state directory mounted read-write for the restart counter. | next to your `compose.yml` |
| `epdg.yaml.example` | The controller's configuration (the same on both nodes). | `/etc/epdg/ha/epdg.yaml` |
| `epdg.aa.yaml.example` | The same in dual-active (below). | `/etc/epdg/ha/epdg.yaml` |
| `epdg-serve.service` | Dual-active only: the serving ePDG on both nodes. `ConditionPathExists=/run/epdg/ha/serving`, not part of the active target, no `[Install]`: only the bucket manager starts and stops it. | `/etc/systemd/system/` |
| `epdgserve.slice` | Dual-active only: the serving container's cgroup, apart from `epdgha.slice` (the control role's kill never reaches it). | `/etc/systemd/system/` |
| `compose.aa.yml` | Dual-active only: the serving unit's override (`EPDG_COMPOSE_AA`: `epdg` in `epdgserve.slice` with `depends_on: !reset []`; its `aaa` is the same as in `compose.ha.yml`, which `epdg-aaa.service` keeps). | next to your `compose.yml` |

Enable `easycore-ha.service` and nothing else. The controller starts the target and then each configured unit by
name, in order, so `systemctl enable epdg-aaa.service epdg-main.service` (their `[Install]` is
`WantedBy=epdg-ha-active.target`) is optional; never enable them for `multi-user.target`. The ePDG's own
compose service that starts the containers at boot must be disabled on both nodes: the controller is the only thing
that starts them.

## What happens, in order

Promotion (the controller calls `Activate`):

1. the role is recorded, then the floating cost goes onto the OSPF interface with `vtysh` and into `frr.conf` (the one
   `ip ospf cost` line of that interface; FRR is never reloaded);
2. the floating addresses: a networkd drop-in in `/run/systemd/network/<network_file>.d/ha.conf`, `networkctl reload`,
   and a wait until they are on the link (added by netlink if networkd is slow);
3. the routes (`ip route replace`);
4. the active marker `/run/epdg/ha/active`;
5. `bpftool net` must show no XDP program on the configured interfaces, and the slice must be empty (a live program or
   process is an old instance: the promotion fails instead of starting a second one);
6. `systemctl start epdg-ha-active.target`, then each unit in order must be active, its sockets bound and its XDP and tcx
   programs attached, within `wait`.

Release (planned moves): `epdg-main` is stopped first (its SIGTERM sends the IKE Deletes and the S2b Delete Session
Requests), then `epdg-aaa`, then the target; the guard goes on, the routes and addresses come off, and the leftovers are
cleaned (the xfrm interface, xfrm states and policies, the routes of the ePDG's protocol number).

Kill (the peer may already serve): the guard goes on, the marker is removed, `1` is written to
`/sys/fs/cgroup/epdgha.slice/cgroup.kill`, and the controller waits until `cgroup.events` says `populated 0`. It never
runs `systemctl stop` or `docker stop` while a process is left in the slice: that SIGTERM would release sessions the
peer owns by then. Routes and addresses come off, the cleanup runs, and the controller waits until its own router-LSA
no longer carries a floating stub; only then are the units reset (their processes are already dead).

The standby keeps the guard on (an nftables table `inet epdg_ha_guard` that drops packets from a floating source leaving
through any interface but `lo`), has no marker, drop-in, address or route, an empty slice and no XDP program, and copies
`sync.paths` and `sync.trees` from the active node every 30 seconds over the pair link (TCP 7845, authenticated with a
token derived from the pair key, served only while the node is active).

## Images on the standby

The compose file names images that are often built locally (not in any registry), so an upgrade on one node can
leave the other with an older tag, and a promotion there would fail on `pull access denied`. The controller therefore
treats the images as part of eligibility:

- On a node that is not active it resolves the images with `docker compose -p $EPDG_PROJECT -f $EPDG_COMPOSE -f
  $EPDG_COMPOSE_HA config --images` (the three values come from `/etc/default/easycore-epdg`) and runs `docker image
  inspect` on each, at most every 30 seconds. A list that cannot be read (file missing, docker down) is logged and
  counts as unknown, not as missing.
- A missing image makes the node **not eligible**: `Eligible To Take Over: No`, `Not Eligible Because: Image Missing:
  <image>`, one `Image Missing: <image>` line per image in `easycore-ha status`, a critical `image-missing` alert, the
  same reason as `not_eligible` (with `eligible`) in `GET /ha/role`, and `missing_images` in the status file and the
  heartbeat. A switchover to it is refused meanwhile.
- The standby then copies the image from the active node: `docker save` on the active, streamed over the pair link
  (`GET /image?ref=<image>` on TCP 7847 of the link address, next to the file sync on 7845), `docker load` on the
  standby. Nothing is pulled from a registry. The endpoint takes a bearer token derived from the pair key under a domain
  of its own (`HMAC-SHA256(pair key, "easycore-ha image sync v1")`; the file sync's and switchover keys do not open it),
  answers only while the node is active, and serves only images the compose files name. A stream is limited to 4 GiB and
  15 minutes; the loaded image ID must equal the active node's (sent as `X-Image-ID`), or the image is removed again and
  the copy counts as failed (retried every 5 minutes). Each served and each fetched image is a line in
  `/var/lib/epdg/ha/audit.log` (`command: image-sync-serve` and `image-sync-fetch`).
- The node is eligible again at the next reading after the image is loaded.

Allow TCP 7847 on the pair link (`ha0`) between the two nodes.

## The public role

Both nodes answer `GET http://<management>:7846/ha/role` (read-only, no sign-in) with the node's role and the pair's
shape, for the cluster view of the other appliances (EasyOpen5GS draws the ePDG pair from it):

```json
{"product": "epdg", "version": "v0.3.0", "paired": true, "term": 2, "maintenance": false, "healthy": true,
 "eligible": true, "alerts": 0, "floating": ["203.0.113.10", "203.0.113.11"], "updated": "2026-12-23T00:30:00Z",
 "node": "b", "hostname": "epdg-b", "role": "active", "management": "192.0.2.12", "transit": "198.51.100.12",
 "loopback": "203.0.113.12", "link": "203.0.113.2",
 "peer": {"node": "a", "hostname": "epdg-a", "role": "standby", "management": "192.0.2.11", "transit": "198.51.100.11",
          "loopback": "203.0.113.11", "link": "203.0.113.1", "lost": false, "silent_seconds": 0.4}}
```

It carries no key, token or MAC address and changes nothing. `role_listen` in `epdg.yaml` moves it (`host:port`) or
turns it off (`off`). Allow TCP 7846 on the management interface from the hosts that read it.

## The signed switchover

The same port serves one call that changes something: `POST /ha/switchover`, so the packet core (EasyOpen5GS) can
switch the ePDG pair from any EasyCore product's HA diagram. An EasyManager that owns the active ePDG node does not use
it: it asks that node's management API (`easycore-epdg-api`, from the EasyCore-ePDG deploy kit), which runs
`easycore-ha switchover` locally. It needs a signature under the **switchover key**, which
each node derives from the pair key (`HMAC-SHA256(pair key, "easycore-ha epdg switchover v1")`): the pair needs
nothing new, and the key opens this call only (the heartbeat and the file sync use keys of their own; the pair key
cannot be recovered from it). The role then carries `"switchover": {"signed": 1, "key_id": "<16 hex>"}`, the key's
name, never the key.

Give the key to the core once, as root on either node:

```
easycore-ha switchover-key
# Switchover Key: <64 hex characters>
# Key ID: <16 hex characters>
```

and put it on the core (`PUT /api/v1/ha/cluster/epdg/switchover-key` with `{"key": "<64 hex>"}`; it is kept in
the core's secret store and never shown again; `GET /api/v1/ha/cluster/epdg` shows its key ID). A new pair key makes
a new switchover key: give the core the new one.

A request carries `X-EasyCore-Time` (Unix seconds), `X-EasyCore-Nonce` (16 to 32 random bytes, hex) and
`X-EasyCore-Signature: v1=<hex HMAC-SHA256(key, "easycore-ha switchover request v1\n" + method + "\n" + path + "\n" +
time + "\n" + nonce + "\n" + hex(SHA-256(body)))>`, and the body `{"node": "a"|"b", "user", "origin", "via"}`, where
`node` is the node to make active. A time more than 60 s from the node's clock, a nonce seen in the last two minutes,
or a bad signature answers 401. The active node checks that the target is its peer, heard, standby, eligible and
caught up, and then releases as `easycore-ha switchover` does; the target already active answers 200 with
`accepted: false` and `code: already_active`; a node that is not active answers 409 `not_active` (ask the other
node); a refusal answers 409 `refused` with the reason. Every answer is signed back (`X-EasyCore-Signature` over
`"easycore-ha switchover reply v1\n" + nonce + "\n" + status + "\n" + hex(SHA-256(body))`). Each authenticated request
is a line in `/var/lib/epdg/ha/audit.log` (`command: remote-switchover`, the target, the user, origin and path the
core reports, the caller's address and the result); refused signatures are logged, not audited.

## Pairing two nodes

In an EasyCore cluster the EasyCore-ePDG deploy kit does all of this:
[`deploy/pair.sh`](https://github.com/Easy5GCore/EasyCore-ePDG/blob/main/deploy/README.md#ha-pair) (`keys`,
`controller`, `render`, `init`) makes the pair key and the WireGuard keys, builds and installs `easycore-ha` at its
pinned tag, renders ha0 and `epdg.yaml`, and runs `easycore-ha init`. The manual steps below are what it does, for a
host built without the kit.

The pair link `ha0` (WireGuard, MTU low enough for the transit path) is the deployer's. On each node:

```
# 1. generate the pair key once and give the same one to both nodes (64 hex characters)
openssl rand -hex 32 > pair.key.hex

# 2. node A
easycore-ha init -node a -hostname epdg-a -management 192.0.2.11 -transit 198.51.100.11 \
    -loopback 203.0.113.11 -link 203.0.113.1 -upstream-rid 198.51.100.1 \
    -peer-hostname epdg-b -peer-management 192.0.2.12 -peer-transit 198.51.100.12 \
    -peer-loopback 203.0.113.12 -peer-link 203.0.113.2 < pair.key.hex

# 3. node B: the same with the values swapped and -node b
```

`init` writes `/etc/epdg/node.yaml` (0640) and `/etc/epdg/ha/pair.key` (0600) and refuses to overwrite either without
`-force`. Then, on each node: `easycore-ha check` (validates `/etc/epdg/ha/epdg.yaml` and `node.yaml` and prints what the
controller would manage), and `systemctl start easycore-ha`. The `-transit` address is the OSPF router ID;
`-upstream-rid` is the router ID of the upstream router, which the controller's OSPF walk must reach for a node to count
as attached. Delete the key file from wherever you generated it.

Before starting, each node needs: FRR running OSPF with the floating link passive and `ip ospf cost` set on it; the
floating link (`ip link add svc0 type dummy`, a persistent `.netdev` and `<network_file>` with no addresses); docker
with the systemd cgroup driver (cgroup v2); and the ePDG's `gtp.restart_counter_file` set to the path in
`restart_counter`.

## Day to day

```
easycore-ha status [-json]
easycore-ha switchover
easycore-ha maintenance on|off [-reason TEXT]
easycore-ha release
easycore-ha promote -force [-override-routing -confirm "override routing"]
easycore-ha switchover-key
```

Without a pair (no `node.yaml`) `easycore-ha run` logs that it is a single node and exits 0.

## Dual-active (buckets)

With `mode: dual-active` (see `epdg.aa.yaml.example`) both nodes serve phones. The AAA stays active/standby: it is
the **control role**, run by the controller exactly as above, with only the AAA's floating address and no status URL,
xfrm cleanup or route. The SWu addresses are **buckets**: `/32`s that each node can hold. The node that holds a bucket
has its address on a dummy link of its own (`swu<i>`, a drop-in like the floating one), announces it as an OSPF stub
whose cost carries a term, and its ePDG answers on it. Bucket 0 is the address the phones are given; the ePDG sends new
tunnels on to the others (`linked_addresses`). The bucket manager runs inside `easycore-ha run` on both nodes and is
the only thing that touches `epdg-serve.service`, its marker `/run/epdg/ha/serving`, the bucket links, the bucket guard
table and the bucket costs.

### How it works

- **The OSPF database is the authority.** Every second the manager reads it (`ha.Assess` per bucket) and decides per
  bucket: adopt, hold or release. A bucket's holder is the router whose LSA carries its stub. The peer channel (UDP
  `peer_port`, 7847, on the pair link; HMAC-SHA256 with a key derived from the pair key, a replay guard per boot and a
  60 s clock window) only speeds things up: each node sends its state every second, Released signals and forwarded
  commands. A lost or blocked channel never makes a node take a bucket the database says the peer holds.
- **Serving first.** A node starts `epdg-serve` (marker, then `systemctl start`) and serves only when its status URL
  answers with a growing uptime, every `serving.listen` socket is bound and the XDP and tcx programs are attached. It
  takes buckets only while it serves, is attached to the area, is not drained and not restarting, and after 8 s of
  that.
- **Adoption.** A bucket is adopted only after it has had no holder in this node's own database for 3 s (longer than an
  LSA takes to reach it plus a tick), and only if the peer's fresh state does not list it, when one of these holds:
  the peer said it Released it (at once); it is this node's preferred bucket; the peer has not been routed for 3 s
  (and this node has been up for the dead interval); the peer has said for a grace time that it does not take buckets;
  or the channel has been silent for the dead interval and the bucket has had no holder for 6 s. The new holder writes
  a new term first (`/var/lib/epdg/ha/buckets.json`), then the cost (`ip ospf cost` of `swu<i>` = 60000 - term, through
  `vtysh` and into `frr.conf` under the one writer lock of the module, never a reload), then the address, then lets the
  address out of the guard and tells the ePDG to accept on it.
- **Release.** Guard on (an nftables table, `inet easycore_epdg_buckets`: packets from a bucket this node does not hold
  are dropped on every interface but `lo`), address off, cost 65535, Released to the peer, the ePDG told to accept
  again (for the next time).
- **A move** (hand-back, operator, drain, restart, rebalance) is run by the holder in one go: read the ePDG's
  per-address view; take the closure of linked buckets (a phone with tunnels on two buckets moves both, or neither);
  refuse when a bucket has a call and the move is not forced; `accept=false`; read again; release the tunnels of each
  bucket at once through the ePDG (`skip_calls` always sent, a deadline of `move_window` - 0.5 s, history reason
  `move`, or `restart` for a drained restart); stop if a call was kept; then the release above. The peer adopts on the
  Released signal; the mover waits up to 15 s for the peer's stub, then records the move. The phones that were on
  the bucket attach again to its new holder.
- **Hand-back.** After a failover, a node that holds its peer's preferred buckets hands them back once the peer has
  taken buckets for `hold_down`: one bucket at a time, 10 s apart, only when it is call-free (`call_free`: no SIP
  signalling for `quiet` and media below `rtp_bps`; a bucket with a call is retried in 30 s). Pinned buckets and
  buckets an operator moved stay put. `auto_handback: false` turns the automatic hand-back off: the buckets stay where
  they are until `easycore-ha bucket handback`.
- **Limits.** At most `max_moves_per_10m` counted moves in the pair in 10 minutes (hand-backs, operator moves,
  rebalance and the hand-backs a reload starts; not forced moves, drains, or the hand-backs after a drained restart or
  an undrain). A bucket that changed holder more than 3 times in 10 minutes is pinned to its holder for 30 minutes.
- **Drained restart** (`easycore-ha serve restart`, and on its own when a file in `serving.reads` arrives by the file
  sync): the node's buckets move to the peer call-free (calls are waited for up to `drain_wait`), `epdg-serve` restarts,
  and once it serves again the peer hands its preferred buckets back. It is refused while the peer does not take
  buckets (unless `-force`, or the node holds nothing); with both nodes due, node a goes first, never both at once.
- **The control role is separate** while both nodes run dual-active: a switchover, release, kill or promotion of the
  AAA never touches a bucket, the serving unit or the bucket costs; stopping or restarting `easycore-ha` changes
  nothing either (the node keeps serving what it holds, and the manager picks it up again from the host at start).
  Only a host shutdown has the manager signal its buckets Released first, so the peer adopts them as soon as FRR
  withdraws the stubs. While the peer runs active-standby (a mode switch, below), bucket 0 follows the control role.

### Invariants

- No bucket is ever announced by both nodes beyond the moment of a conflict: a node that sees both stubs drops its own
  if its cost is the higher (an older term), node b on a tie. Only that bucket moves.
- A node sends nothing from a bucket address it does not hold (the guard), and a guard that is wrong is rewritten
  (read back every 10 s).
- A node that does not serve holds nothing: serving down for 10 s releases every bucket (signalled, so the peer
  adopts at once) and the unit is restarted with a 30 s backoff.
- The term only grows: each adoption takes the highest term the node knows (its own, the database's, the peer's) plus
  one, written to disk before the stub.
- A move with calls is refused unless forced, and a forced move is never counted against the limit.

### Failure cases

| What happens | What the pair does |
| --- | --- |
| A node dies (power, kernel) | Its stubs stay in the database until the dead interval; then the survivor adopts every bucket (the peer is not routed for 3 s). Its `bucket_adopt` events say `failover` and `from` the dead node. |
| A node returns | It serves, takes buckets after 8 s, gets its preferred buckets back after `hold_down`, one at a time, call-free. |
| A host shuts down | Released signals, then FRR flushes its LSA: the survivor adopts at once, no dead interval. |
| The serving ePDG fails on one node | After 10 s the node releases its buckets (signalled) and restarts the unit; the peer takes them. |
| The peer channel is blocked or lossy | Nothing moves while both nodes are routed: the database decides. Hand-backs wait for a fresh peer state. |
| Both nodes announce a bucket (a stale node, a split) | The higher cost (older term) withdraws it; the other buckets are untouched. |
| The two nodes disagree on a bucket's preferred node | No node adopts it as preferred and none hands it back; an alert says so. |
| The OSPF database cannot be read | Nothing is adopted or released; the buckets show `unknown`. |
| A bucket keeps moving | Pinned to its holder for 30 minutes (`pinned` event). |

### Settings and reload

`weights`, the `preferred` node of each bucket, `auto_handback`, `hold_down`, `max_moves_per_10m` and `call_free` can
change without a restart: edit `/etc/epdg/ha/epdg.yaml` and run `easycore-ha buckets reload` **on both nodes** (each
node applies its own file; until both have, a changed preferred node is nobody's). A changed preferred node starts the
call-free hand-backs, within `max_moves_per_10m`. A change of the addresses, links, routes, serving, guard table, ports,
timers or mode is refused with the reason (restart the controller for those, the buckets moved off first). The weights
are the target split of the sessions that the status compares with; the kit computes the preferred nodes from them.

### Commands

```
easycore-ha buckets [-json]                                 the buckets, who holds them and why, the balance, alerts
easycore-ha buckets events [-after SEQ] [-limit N] [-json]  the event feed
easycore-ha buckets reload [-json]                          apply the settings above
easycore-ha bucket move -addr A -to a|b [-force] [-json]    move one bucket (and the ones linked to it)
easycore-ha bucket drain -node a|b [-force] [-json]         move every bucket off a node; it takes none until undrained
easycore-ha bucket undrain -node a|b [-json]
easycore-ha bucket handback [-json]                         hand the preferred buckets back now (call-free)
easycore-ha bucket rebalance [-json]                        the same, named rebalance in the feed
easycore-ha serve restart -node a|b|both [-force] [-json]   drained restart of the serving ePDG
easycore-ha buckets retire [-force] [-json]                 this node leaves dual-active (a mode switch, below)
```

Either node takes every command and forwards it to the node it belongs to; the commands talk to the manager over
`/run/epdg/ha/buckets.sock` (root only). A command answers `{"accepted", "reason", "moved", "skipped_calls"}` and exits
1 when refused. On an active-standby node `buckets -json` answers `{"mode":"active-standby"}` and exits 0. The public
role (`/ha/role`) carries `mode` and, in dual-active, `buckets` (address, holder, preferred node).

The event feed is a ring of the last 10000 events in memory, per run of the manager: `boot_id` changes when the
controller restarts, and a reader then starts again from 0. `next` is the sequence to pass as `-after` next time.
Types: `bucket_adopt` (`reason` failover with `from`, a move's reason with `from`, or start), `bucket_release`,
`bucket_move` (`from`, `to`, `reason` handback, operator, drain, failover, restart, rebalance, control or retire,
`released` and `skipped_calls` on the first bucket of a move, `duration_ms`), `conflict`, `pinned` and `weight_change`. The mover
records a move once the new holder announces the bucket; a failover is recorded by the node that adopted.

### Installing

Both nodes: `epdg-serve.service` and `epdgserve.slice` in `/etc/systemd/system/` (never enabled), `compose.aa.yml` as
`EPDG_COMPOSE_AA` (`EPDG_COMPOSE_HA` stays `compose.ha.yml`), `epdg-main.service` disabled, one dummy link and networkd file per bucket (`swu<i>`,
`10-swu<i>.network`, no address, passive in OSPF). In the ePDG's own configuration S2b and SWm use the node's own
addresses, not a floating one (the AAA must accept SWm from both nodes). The bucket routes carry no source: each reply
leaves from the bucket the phone came to (the EasyCore-ePDG kit also adds policy rules `From=<bucket>/32` for them).

### Switching the mode

A pair switches between active-standby and dual-active one node at a time, with the phones attached. What makes that
safe while the two nodes run different modes:

- **One identity in both modes.** The identity hash covers the floating addresses and, in dual-active, bucket 0 (which
  must be the active-standby service address, `EPDG_IP`): {AAA, `EPDG_IP`, extras} either way, so a dual-active node
  pairs with an active-standby one and Make Active works between them. Every other product's identity is unchanged.
- **The mode in the heartbeat.** Each node sends its mode (`mode`, left out in active-standby, so an active-standby
  heartbeat is byte for byte the old one); the controller shows it as `peer.mode` and raises a `pair-mode` warning
  while the two differ.
- **Bucket 0 follows the control role** while the peer is not known to run dual-active: only the control role's
  active node adopts it (at once when the peer said Released, else after 3 s with no holder), the other drops it.
  A release of the control role (Make Active) drops bucket 0 before the controller signals Released, so the
  active-standby peer that takes over on that signal never announces `EPDG_IP` beside it; a kill gives it up on the
  next tick and the peer waits for the stub to go, as on any kill (with a peer not heard since the controller started,
  a kill keeps it: nobody would take it over). A peer not heard yet counts as active-standby for
  adopting and as unknown for dropping: a controller restart keeps what the node holds. The other buckets keep their
  rules (an active-standby peer takes none, so the dual-active node adopts them). `buckets -json` shows `peer_mode`,
  `control_active` and `bucket0_follows_control`.
- **`buckets retire`** is how a node leaves dual-active: refused on the control role's active node (Make Active to
  the peer first) and with calls on its buckets unless `-force`. It releases every bucket it holds (the tunnels first,
  signalled), stops serving (marker, `epdg-serve`), deletes the bucket guard table and the bucket routes, and leaves
  the manager idle (`retired`) until the controller restarts in the new mode. On a node with no manager it deletes a
  leftover guard table and accepts. An active-standby controller also deletes a leftover guard table at start (it
  would drop `EPDG_IP`, a bucket address).
- **The environment file is the same in both modes** (`EPDG_COMPOSE_HA` and `EPDG_COMPOSE_AA` both set): the file sync
  copies it from the active node to a peer that may run the other mode.

The order, with S the control role's standby and X its active node. Each mode change is the kit's
`POST /api/v1/ha/mode` on a control standby (render, then restart the controller); every step waits for its check.
Make Active waits until the node that runs it shows its peer as a standby that is eligible, caught up and
`identity_ok` (its own status says so a heartbeat earlier, and a switchover asked in between is refused).

To dual-active (prerequisites: the ePDG's S2b and SWm on each node's own addresses; this controller and kit on both
nodes; the environment file with both overrides, `compose.aa.yml`, `epdg-serve.service` and `epdgserve.slice` on both):

1. S to dual-active. Check on S: standby, eligible, `peer.identity_ok`; buckets serving ready, `peer_mode`
   active-standby, `bucket0_follows_control` true, bucket 0 not held. On X: `peer.mode` dual-active.
2. Make Active from X to S. Check: S active and announcing `EPDG_IP` (bucket 0) and the AAA; X standby.
3. X to dual-active. Check: both `peer_mode` dual-active, `bucket0_follows_control` false; X taking, eligible,
   `peer.identity_ok`.
4. The core gives the phones the bucket list; `bucket handback`. Check: the preferred layout.

Back to active-standby (X the control role's active node, S its standby):

1. The core gives the phones `EPDG_IP` only; wait for the DNS TTL.
2. `bucket drain -node S`. Check: S holds nothing.
3. On S: `buckets retire`, then S to active-standby. Check on S: standby, eligible, `peer.identity_ok`, `peer.mode`
   dual-active. On X: `peer_mode` active-standby, `bucket0_follows_control` true.
4. Make Active from X to S. Check: S active and announcing `EPDG_IP` and the AAA; X holds no bucket 0.
5. On X: `buckets retire`, then X to active-standby. Check: X standby, eligible, `peer.identity_ok`; every phone on S.

A rollback: after step 1 of the way to dual-active, retire S and render it active-standby again; after step 2, Make
Active back to X, then the same; after step 3, the way back. While the pair is mixed, the dual-active node serves
`EPDG_IP` only while its serving ePDG is up: a serving failure there leaves the address down until the unit is back
(or the control role moves).

## Testing a pair

1. `easycore-ha check` on both nodes; `easycore-ha status` shows one node `Active` and the other `Standby`, and
   `Files Caught Up: Yes` on the standby.
2. `easycore-ha switchover` and watch the roles swap; the floating addresses, the route and the sockets must move
   with the role (`ip -4 addr show svc0`, `ss -lnu`, `bpftool net`).
3. Stop the active node's VM or controller (a hard failure): the standby promotes after the peer-lost and confirm
   times; a phone attaches again on its own.
4. A node must never serve from both: while the old active is paused, check that its `epdg_ha_guard` table counts
   drops (`nft list table inet epdg_ha_guard`) and that no floating address answers from it.
5. Dual-active: `easycore-ha buckets` on both nodes shows the same holders, each bucket on its preferred node, and the
   peer channel fresh; `easycore-ha bucket move -addr <bucket> -to <other node>` moves it (and its phones), and
   `easycore-ha bucket handback` brings it back; stopping one node moves its buckets to the other after the dead
   interval, and they come back `hold_down` after it returns. `easycore-ha buckets events -json` records each step.

The module's tests run without root: `go test ./...` (a fake host and a fake filesystem root stand in for systemctl,
ip, nft, vtysh, bpftool, cgroups and /proc). The bucket manager's tests run two managers against a simulated OSPF area
(propagation delay, dead interval), a fake ePDG per node with phones that attach again, and a lossy or blocked peer
channel, and check every 100 ms that no bucket is announced by both nodes.
