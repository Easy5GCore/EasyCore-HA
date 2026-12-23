# ePDG pair packaging

An active/standby pair of ePDG hosts: a VectorCore ePDG and its AAA, both in Docker, on two VMs. One node is active:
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
| `easycore-epdg.env.example` | `EPDG_PROJECT`, `EPDG_COMPOSE`, `EPDG_COMPOSE_HA`, read by the two services. | `/etc/default/easycore-epdg` |
| `compose.ha.yml` | The compose override: `restart: "no"`, `cgroup_parent: epdgha.slice`, and the state directory mounted read-write for the restart counter. | next to your `compose.yml` |
| `epdg.yaml.example` | The controller's configuration (the same on both nodes). | `/etc/epdg/ha/epdg.yaml` |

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

## The public role

Both nodes answer `GET http://<management>:7846/ha/role` (read-only, no sign-in) with the node's role and the pair's
shape, for the cluster view of the other appliances (EasyOpen5GS draws the ePDG pair from it):

```json
{"product": "epdg", "version": "v0.3.0", "paired": true, "term": 2, "maintenance": false, "healthy": true,
 "alerts": 0, "floating": ["203.0.113.10", "203.0.113.11"], "updated": "2026-12-23T00:30:00Z",
 "node": "b", "hostname": "epdg-b", "role": "active", "management": "192.0.2.12", "transit": "198.51.100.12",
 "loopback": "203.0.113.12", "link": "203.0.113.2",
 "peer": {"node": "a", "hostname": "epdg-a", "role": "standby", "management": "192.0.2.11", "transit": "198.51.100.11",
          "loopback": "203.0.113.11", "link": "203.0.113.1", "lost": false, "silent_seconds": 0.4}}
```

It carries no key, token or MAC address and changes nothing. `role_listen` in `epdg.yaml` moves it (`host:port`) or
turns it off (`off`). Allow TCP 7846 on the management interface from the hosts that read it.

## Pairing two nodes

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
```

Without a pair (no `node.yaml`) `easycore-ha run` logs that it is a single node and exits 0.

## Testing a pair

1. `easycore-ha check` on both nodes; `easycore-ha status` shows one node `Active` and the other `Standby`, and
   `Files Caught Up: Yes` on the standby.
2. `easycore-ha switchover` and watch the roles swap; the floating addresses, the route and the sockets must move
   with the role (`ip -4 addr show svc0`, `ss -lnu`, `bpftool net`).
3. Stop the active node's VM or controller (a hard failure): the standby promotes after the peer-lost and confirm
   times; a phone attaches again on its own.
4. A node must never serve from both: while the old active is paused, check that its `epdg_ha_guard` table counts
   drops (`nft list table inet epdg_ha_guard`) and that no floating address answers from it.

The module's tests run without root: `go test ./...` (a fake host and a fake filesystem root stand in for systemctl,
ip, nft, vtysh, bpftool, cgroups and /proc).
