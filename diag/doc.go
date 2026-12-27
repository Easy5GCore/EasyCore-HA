// Package diag is the shared troubleshooting toolbox of every Easy5GCore node: bounded
// diagnostic runners and a support-bundle builder, so that a node can be debugged through
// its API with no shell.
//
// # Tools
//
// ping, traceroute (or mtr), dig, a TCP/UDP port check, interface/route/neighbour/rule
// dumps, ss sockets, journal reads and a packet capture (tcpdump). Every tool is a
// [hostjob.Kind]: the API user queues a typed request and the root agent runs it, because
// the API's service sandbox has no netlink, no raw sockets and no journal. Requests are
// validated twice (at submit and in the executor), run as argv with no shell and a cleared
// environment, and are capped in time, bytes and packets. A capture is the only long job;
// there is at most one per node (its lock class).
//
// # Support bundle
//
// [BuildBundle] writes a tar.gz with a manifest (it is the last member and the job result):
// versions, unit status, recent journals, configuration files with secrets redacted by a
// pluggable [Redactor], the HA state, network state and disk usage. It stops adding members
// at the size cap and says what it left out.
//
// # Use
//
// The root side calls [Register] with a [Config]; the API side builds a [Manager] from the
// same Config, queues jobs, waits for them and opens their result files. Package diag knows
// nothing of HTTP: each product puts its own routes and permissions on the Manager.
package diag
