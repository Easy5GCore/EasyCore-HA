# EasyAGW pair packaging

An active/standby pair of EasyAGW hosts (the trusted Wi-Fi access gateway of
[Easy5GCore/EasyAGW](https://github.com/Easy5GCore/EasyAGW)) on two VMs. One node is active: it holds the floating
RADIUS address (`TWAG_IP`, which is also the SoftGRE tunnel endpoint), announces it into OSPF and runs the gateway daemon
`easyagw`. The other holds none of it and runs no daemon. `easycore-ha` is the controller on each node (package `ha` of
this module, with `agw` as its network part and `filedata` as its data part), built with
`-ldflags "-X main.productName=agw"` (`make agw-dist`). There is no dual-active mode and there are no buckets: those
are the ePDG's. All addresses below are documentation addresses.

Each node keeps its own identity towards the core: S2a (GTPv2-C and GTP-U) leaves from the node's own loopback, and its
Diameter Origin-Host towards the AAA (STa) is its own. So the SMF and the AAA see two peers, the controller moves no GTP-C
restart counter, and a node that dies leaves sessions the SMF cleans on the path failure and the AAA on the peer loss.

## Files

| File | What it does | Install as |
| --- | --- | --- |
| `easycore-ha` | The static binary (`make agw-dist`). | `/usr/local/bin/easycore-ha` |
| `easycore-ha.service` | The controller. `Type=notify`, `WatchdogSec=10s`, `Restart=always`; runs only where `/etc/agw/node.yaml` exists. Stopping it changes nothing on the host. | `/etc/systemd/system/` |
| `agw-ha-active.target` | `ConditionPathExists=/run/agw/ha/active`: nothing starts on a node that is not active. | `/etc/systemd/system/` |
| `agwha.slice` | The cgroup the daemon lives in. The kill works on it. | `/etc/systemd/system/` |
| `easyagw.service.d-ha.conf` | A drop-in for the kit's `easyagw.service`: `Slice=agwha.slice`, `PartOf=agw-ha-active.target`, `ConditionPathExists=/run/agw/ha/active`. The daemon starts only on the active node, and its own restart after a kill is refused. | `/etc/systemd/system/easyagw.service.d/ha.conf` |
| `agw.yaml.example` | The controller's configuration (the same on both nodes). | `/etc/agw/ha/agw.yaml` |

Enable `easycore-ha.service` and nothing else. `easyagw.service` must not be enabled for `multi-user.target` on a pair
node: the controller starts it by name.

The HA files live under `/etc/agw`, `/run/agw/ha` and `/var/lib/agw/ha`, not under the daemon's own `/etc/easyagw`,
`/run/easyagw` and `/var/lib/easyagw`: the daemon's unprivileged user may write those.

## What happens, in order

Promotion (the controller calls `Activate`):

1. the daemon's slice must be empty (a live process is an old instance: the promotion fails instead of starting a second one);
2. the role is recorded, then the floating cost goes onto `twag0` with `vtysh` and into `frr.conf` (the one `ip ospf cost`
   line of that interface; FRR is never reloaded);
3. the floating address: a networkd drop-in in `/run/systemd/network/10-twag0.network.d/ha.conf`, `networkctl reload`, and a
   wait until it is on the link (added by netlink if networkd is slow). OSPF announces it from now on;
4. `active` into the daemon's role file (`/run/easyagw/role`, written atomically: the daemon reads it at start and polls it
   every second);
5. the active marker `/run/agw/ha/active` (it holds the time of the promotion);
6. `systemctl start agw-ha-active.target`, then `easyagw.service`; it must be active with its RADIUS sockets bound on the
   floating address within `wait`;
7. the daemon's own health (`GET /api/v1/health`, no sign-in) must say `role: active` with `radius_listener` (and
   `radsec_listener` when RadSec is on) up within `wait`. The STa peer and the S2a echo are not waited for: they are
   health checks of the active node like any other;
8. with an access side (`access.interface`: the VLAN interface or the tunnel bridge), `count` gratuitous ARPs for the
   virtual gateway from that interface's MAC address, `interval` apart. Each reconcile of the active node (every 5 s)
   sends one more for `repeat_for` after the promotion, so an access point whose SoftGRE tunnel the daemon learns a little
   later gets one too. A missing interface is not a failure (the daemon announces the gateway itself when it turns active).

Release (switchover, maintenance hand-over, health): `standby` into the role file first (the daemon stops its RADIUS
listeners and sends an S2a Delete Session for each session; the controller waits up to `stop_wait` until its health says
`role: standby`), then `easyagw.service` and the target are stopped (its SIGTERM releases whatever is left); the guard
goes on, the address comes off, the cost goes back to the standby's, and the cleanup runs.

Kill (the peer may already serve): the guard goes on, the marker is removed, `standby` goes into the role file, `1` is
written to `/sys/fs/cgroup/agwha.slice/cgroup.kill`, and after a short wait the address comes off; the controller then
waits until its own router-LSA carries no floating stub and the slice is empty, deletes what the killed daemon left in
the kernel (`cleanup.links`: `gtp0` with its PDP contexts and the tunnel bridge; `cleanup.link_prefixes`: the per-AP
GRE ports `gre-...`), and only then resets the unit state. It never runs `systemctl stop` while the daemon lives. Its
own `Restart=on-failure` is refused by the condition, because the marker is gone.

The standby keeps the guard on (an nftables table `inet agw_ha_guard` that drops packets from the floating source
leaving through any interface but `lo`), has no marker, drop-in or address, `standby` in the role file, an empty slice,
and copies `sync.paths` and `sync.trees` from the active node every 30 seconds over the pair link (TCP 7845,
authenticated with a token derived from the pair key, served only while the node is active). The EasyAGW kit syncs the
daemon's live settings that way (the SSID table, the per-AP RADIUS secrets, the log level: its management API exports
them on the active node and merges them into the standby's own configuration), so a promoted standby answers the same
access points the same way.

## Health

On the active node a check must fail for 60 seconds before it counts (the daemon restarts on failure): the unit, its
RADIUS sockets, the daemon's health answering (`daemon`), the daemon's role (`daemon role`) and each of the daemon's own
checks that `checks` names (`daemon sta`, `daemon s2a_echo`, `daemon gtp0`, `daemon radius_listener`,
`daemon radsec_listener`; an empty list counts every check the daemon reports). A failing active node hands the service
to a healthy, eligible standby, as the ePDG pair does; the flap hold keeps it from coming straight back. Leave `sta` and
`s2a_echo` out of `checks` if an AAA or SMF outage, which the standby cannot cure, should not move the pair.

A standby is healthy while it holds nothing: no socket on the floating address, no process in the slice, the guard on
and the unit installed.

## The public role, the signed switchover, the CLI

The same as the ePDG pair's (see [the ePDG packaging](../epdg/README.md#the-public-role)): `GET
http://<management>:7846/ha/role` answers `"product": "agw"` and `"mode": "active-standby"`; `POST /ha/switchover` on the
same port takes the signed switchover from the packet core (`PUT /api/v1/ha/cluster/agw/switchover-key` there; `easycore-ha
switchover-key` prints the key). `easycore-ha status`, `switchover`, `maintenance on|off`, `release`, `promote -force`,
`init`, `check` and `version` work as for the ePDG; `buckets`, `bucket` and `serve` are refused.

## Pairing two nodes

In an EasyCore cluster the EasyAGW deploy kit does all of this (`deploy/pair.sh keys`, `controller`, `render`, `init`, and
the same steps by its management API). For a host built without the kit, follow the ePDG's manual steps with
`/etc/agw` in place of `/etc/epdg`, `agw.yaml` in place of `epdg.yaml`, and the four unit files above. Then on each node,
node A first:

```
systemctl enable --now easycore-ha.service
```
