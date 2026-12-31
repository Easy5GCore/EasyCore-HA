# EasyCore-HA

The shared high-availability controller of the Easy5GCore appliances. A pair is two VMs, one active and one standby.
The active node holds the product's floating service addresses and runs its services. The standby holds the same
configuration and replicated data with its services stopped.

This is a Go library. A product (EasyOpen5GS, EasyIMS, EasyDNS, EasyManager, the ePDG host and the EasyAGW host) links it into its agent and supplies the
parts that are specific to it: the network and service handling, and the pairing user experience. The controller, its
rules, the database replication and the control CLI are the same everywhere.

There is no fencing and nothing reaches a hypervisor. Split brain is prevented inside each VM: a node promotes only when
the OSPF link-state database, as the routers see it, shows no other routed holder of the floating addresses, and an
active node that is outranked, isolated or unhealthy gives the service up by itself.

```
go get github.com/Easy5GCore/EasyCore-HA@v0.4.0
```

## The EasyCore cluster

EasyCore deploys as one cluster of four pairs and EasyManager: the EasyOpen5GS core, EasyIMS, the ePDG and EasyDNS,
nine hosts, ten when EasyManager is a pair too. All of them use this controller, and EasyManager claims each product
with this module's `ownerclaim`. Every EasyCore repository shows the same two diagrams. The order to deploy the
cluster is in EasyManager's
[deployment workflows](https://github.com/Easy5GCore/EasyManager/blob/main/docs/guides/deployment-workflows.md).

**L3 logical.** Every service is a /32 on a dummy interface, announced over OSPF, and the /32s float on the active node
of each pair. Inside each pair, ha0 is a WireGuard link (UDP 51844; the ePDG pair uses 51852) that carries the heartbeat (UDP 7843, also sent
over the management network) and the replication or file sync. Between the pairs, the core announces the UE pools over
eBGP, loopback to loopback, to EasyIMS and EasyDNS, with four sessions each.

![HA L3 logical: four active/standby pairs, ha0, heartbeat and replication in each](docs/images/architecture/ha-l3-logical.png)

**L3 physical.** Every host has a management NIC and a transit NIC.

![HA L3 physical: nine hosts, each with a management NIC and a transit NIC](docs/images/architecture/ha-l3-physical.png)

The diagrams are generated and checked in
[EasyOpen5GS](https://github.com/Easy5GCore/EasyOpen5GS/blob/main/docs/diagrams/README.md).

## Packages

| Package | What it holds |
| --- | --- |
| `ha` | The controller: decision rules, heartbeat, term and state, the control socket, the supervisor that feeds the watchdogs, the egress guard contract, alerts and the OSPF walk (`Assess`). |
| `hanode` | A node's own identity (`node.yaml`: role letter a or b, link addresses), the link address helpers and the product that names every path (`Configure`). Never read from the replicated database. |
| `hactl` | The client side of the control socket: status, switchover, forced promote or release, maintenance, redeploy requests. |
| `hadb` | The database role manager that implements `ha.Data`: MariaDB with GTIDs (one or several databases), MongoDB replica set `rs0` for a product that has one, the re-seed (with the product's accounts when asked) and the archive of a node's data before a re-seed replaces it. |
| `ospfview` | Parses FRR's `show ip ospf database router json` and `network json` into the `ha.LSDB` the walk reads. |
| `filesync` | Copies an allowlisted set of files and trees from the active to the standby over the pair link every 30 s (owners by name, deletions to a trash with a mass-delete guard, consistent SQLite snapshots, a token derived from the pair key). For a product without a database, it is the `Follow` pass. |
| `filedata` | `ha.Data` for a product without a database: the active node serves its files on the pair link, `Follow` is one `filesync` pass. |
| `epdg` | `ha.Network` for an ePDG host (VectorCore ePDG and AAA in Docker): floating addresses, routes, cost, units, the egress guard and the kill by cgroup, driven by one YAML file. |
| `agw` | `ha.Network` for an EasyAGW host (the trusted Wi-Fi access gateway), active/standby: the floating RADIUS address (`TWAG_IP`) and its cost, the daemon's role file, its unit and slice, its own health (`/api/v1/health`: RADIUS listener, STa, S2a echo, gtp0), the gratuitous ARP for the access gateway, the egress guard, the kill by cgroup and the cleanup of what a killed daemon leaves, driven by one YAML file. |
| `ownerclaim` | The owner-claim protocol: an app takes ownership of a node with one pasteable code (pinned HTTPS, HKDF keys, MACed hello and claim, sealed owner token). One implementation, parametrised by a `Spec` (product, code prefix, display name, claim endpoints); built-in specs `EasyDNS`, `EasyOpen5GS` and `EasyIMS`. Standard library only. `Spec.NewOffer` is the node's side, `Spec.NewClaimer` and `Spec.NewClient` the claiming app's. |
| `hostjob` | The generic root job runner: one job envelope and state machine for every transport (root agent socket, path unit, in-process), a closed registry of typed job kinds (no generic exec, no shell strings), confirm and revert through transient systemd timers that outlive a crashed API, a boot guard, detached units for jobs that restart the API (upgrade, reboot), and reconcile. File system, systemd and clock are interfaces; `hostjob/hostjobtest` has in-memory fakes. Standard library only. |
| `release` | The shared half of the release-push upgrade: the signed manifest (`release.json`, ed25519 `release.sig`), the keyring, size-capped streaming of an upload, verified unpacking into `<root>/<version>/` (trust and every path and sha256 checked before anything appears), and the installed/previous bookkeeping for rollback. Installs nothing and needs no root. |
| `oscfg` | One contract for OS settings on every node: host name and `/etc/hosts`, resolvers, time zone and chrony sources, the management NIC (systemd-networkd) with its confirm window, the OS update policy and the reboot/shutdown rules for a pair. Pure validators and renderers returning the files to write; golden-tested. |
| `signedreq` | The HMAC signing of the ePDG pair's signed switchover (`POST /ha/switchover` on the role port), extracted from `cmd/easycore-ha`: key derivation from the pair key, request and reply MACs, nonce cache, `Verifier` (the node) and `Signer` (the caller). The wire is frozen and pinned by golden vectors. Standard library only. |
| `standbyauth` | The owner-token gate of an HA standby node, extracted from EasyDNS's Leave the pair: bearer token only, checked against the read-only replica without recording its use, owner account and caller addresses enforced, failed attempts limited, every decision handed to an audit callback, nothing written. Generic: a product adapts `Verifier` and `OwnerSource`. Standard library only. |
| `cmd/easycore-ha` | The ePDG pair's daemon and command line (`run`, `status`, `switchover`, `maintenance`, `release`, `promote`, `init`, `switchover-key`, `check`), and the public role on TCP 7846 with its one signed call, the packet core's remote switchover. Packaging: [packaging/epdg](packaging/epdg/README.md); `make epdg-dist` builds the tarball. Built with `-ldflags "-X main.productName=agw"` it is the EasyAGW pair's (the same commands, no dual-active): [packaging/agw](packaging/agw/README.md), `make agw-dist`. |

What stays in each product: the code that implements `ha.Network` (addresses, FRR, units, the guard rules), the pairing
commands and the API and UI. See [docs/integration.md](docs/integration.md).

## hostjob

`hostjob` runs privileged host changes as typed jobs. A product registers the kinds it supports (`os.host`,
`release.install`, `net.mgmt` and so on) with a validator and a runner each; anything else is refused. The API side
(`Submitter`) validates a request and writes `<id>.req.json`; the root side (`Executor`) runs it and writes
`<id>.state.json`. A kind with a `ConfirmSpec` arms a transient systemd timer before it changes anything, so an
unconfirmed change reverts even if the API dies or the host reboots (`GuardBoot` is the boot-time check). A kind with
`Detach` runs in its own transient unit and survives the restart it causes. `RunCLI` implements the ctl subcommands
(`run`, `revert`, `confirm`, `process`, `guard`, `reconcile`). See the package documentation.

## Owner claim at birth (preseed)

A node EasyManager is about to create has no certificate and nobody to read a code to. In preseed mode the manager makes
the secret itself and puts only a verifier of it (`Spec.NewPreseed`, 2 h expiry, caller addresses, manager name) into
the node's cloud-init seed at `/etc/<product>/owner-preseed.json`. On first start the node calls `Spec.TakePreseed`: it
makes an `Offer` bound to the certificate it just made, and shreds the file and cloud-init's copies. The manager claims
with `Spec.NewPreseedClient(secret, url, timeout)`; the node's hello reply names its certificate fingerprint inside a
MAC keyed by the verifier, so the pin is authenticated without being known in advance and is returned in
`Result.Node.Fingerprint`. The node's API checks `Offer.CallerAllowed` before it answers a claim. The ordinary owner
codes and their claim wire are unchanged and pinned by golden tests.

## Guides

- [Integrating the module](docs/integration.md)
- [How the controller decides](docs/controller-rules.md)
- [File sync](docs/filesync.md)

## Development

```
go vet ./...
go test ./...
```

The tests use fakes for the network, the databases and the clock; nothing needs root or a real database.
