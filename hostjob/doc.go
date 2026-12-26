// Package hostjob is the generic root job runner of the Easy5GCore appliances.
//
// One envelope and one state machine serve every transport: the products' root
// agents (HTTP on a unix socket), EasyManager's path-unit helper and the ePDG's
// in-process API. A job is a typed request for one kind of host change from a
// closed, compiled-in registry. There is no generic exec and no shell string:
// a kind is a name, a validator for its typed arguments and a runner, and the
// agent refuses every name it does not know.
//
// # Files
//
// Under one directory (for example /var/lib/<product>/hostjobs, mode 0770
// root:<group>):
//
//	<id>.req.json    the request, written by the API user (Submitter)
//	<id>.act.json    a confirm, revert or cancel request, written by the API user
//	<id>.state.json  the state, written only by root (Executor)
//
// The id is a ULID, so a directory listing is in time order. All files are
// replaced atomically (temporary file, fsync, rename). A job with no state file
// is queued. Root also appends every transition to a root-only audit file
// (hostjobs.jsonl).
//
// # State machine
//
//	queued -> running -> succeeded | failed
//	running -> awaiting_confirm -> succeeded (confirmed) | reverted
//	queued -> canceled
//
// Succeeded, failed, reverted and canceled are terminal.
//
// # Confirm and revert
//
// A kind with a ConfirmSpec applies its change and then waits for a confirm. Before it
// touches anything, the executor arms a transient systemd timer unit
// (<product>-revert-<id>) that runs "<ctl> revert <id>" when the window ends.
// systemd owns the timer, so the revert still fires if the API or the agent has
// died, and a confirm simply stops the timer. [Executor.GuardBoot] is the boot
// guard: after an unexpected reboot every transient unit is gone, so it reverts
// every job that was not confirmed. Run it from a oneshot unit ordered before
// the network and the API.
//
// # Detached kinds
//
// A kind with Detach set (upgrade, reboot, shutdown) runs in its own transient
// service unit (<product>-job-<id>) so that it outlives the restart of the API
// and the agent that it causes. When the API comes back it reads the job files
// ([Store.NonTerminal]); root's [Executor.Reconcile] settles jobs whose unit is gone.
//
// # Safety
//
//   - Arguments are validated twice: when the request is submitted and again in
//     the executor, which also checks the owner of the request file.
//   - One job per lock class (default: the kind name). The class "*" excludes
//     every other kind. Locks are file locks (released when a process dies) and
//     the Submitter refuses a request that conflicts with an unfinished job.
//   - An idempotency key makes a retried submit return the first job.
//   - Logs are redacted and capped; request and argument sizes are capped.
//
// Everything that touches the host (files, locks, systemd) sits behind the [FS]
// and [Systemd] interfaces. Package hostjobtest holds in-memory fakes, so
// products can test their kinds without root.
package hostjob
