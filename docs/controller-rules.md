# How the controller decides

Each node runs one controller. It reads the routing view every second, listens to the peer's heartbeats on two paths,
and decides in a loop. Nothing here needs a hypervisor.

## Roles

`standby`, `promoting`, `active`, `demoting` and `fault`. Only an active node holds the floating addresses and runs the
services. A `fault` node cannot serve and never promotes until it is healthy again. A node boots as standby. There is no
automatic failback.

## When a standby promotes

Three things must hold together, without a break, for the confirm time:

- **Eligible**: the node is healthy and its data is current.
- **Exclusive**: the OSPF walk shows no routed holder of the floating addresses but this node.
- **A trigger**: the peer released the service; or it lost the service and holds nothing; or it was last seen holding
  and is lost on both heartbeat paths or has not been a routed holder for the detach time; or nobody holds and this
  node ranks first.

## When an active node gives up the service

| Rule | Cause | How |
| --- | --- | --- |
| D1 | The peer is a routed holder with a lower cost (equal cost: node b yields). | kill |
| D2 | The peer is heard active with a higher term (equal: node b yields). | kill |
| D3 | This node is isolated from the routers while the peer is heard, attached and healthy. | kill |
| D4 | A critical check keeps failing while the peer can take over. | release |
| D5 | The operator asks for a switchover. | release |

Release stops the services in order, then turns the egress guard on and removes the addresses. Kill turns the guard on
first and removes everything by force, for when the peer may already serve.

## Safety nets

- A standby or fault node that holds a floating address, or whose own router-LSA carries a floating stub, kills at once.
- Maintenance freezes the promotion triggers and D3 and D4. D1, D2 and the safety net always apply.
- The supervisor feeds the systemd watchdog and the softdog only while the controller is demonstrably working, so a
  stuck controller restarts or reboots its VM.
- Every side effect goes through a permission gate that is revoked when an action is abandoned.

## Data

MariaDB replicates by GTID and MongoDB by replica set `rs0`, asynchronously. A standby waits a grace period for
replication to catch up before promoting without it (the event is alerted and the newer data archived). A node whose
copy cannot follow the active is re-seeded by the active, after its own data is archived.

## Operator commands

Through `hactl`: status, switchover, forced promote or release (with `OverrideRouting` and a confirmation string),
maintenance on or off, and re-seed.
