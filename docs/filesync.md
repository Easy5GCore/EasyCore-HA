# File sync

`filesync` copies an allowlisted set of files from the active node to the standby over the pair link. Run it as the
standby's `Follow` pass, every 30 seconds, or on its own ticker.

## Allowlist

Both sides are configured with the same lists:

- `Paths`: single files. A file that vanished on the active stays on the standby.
- `Trees`: directory trees (a voicemail spool, a state directory). Directories are created with the active's mode and
  owner. A file that vanished from a tree on the active is moved to `TrashDir/<UTC time>/<path>` on the standby, never
  deleted outright, and trash older than 30 days is pruned. A pass that would move more than max(10 files, 20 %) of a
  tree's files is refused with `ErrMassDelete` (an unmounted or emptied spool on the active must not empty the
  standby); a tree missing on the active is never cleaned.

The server serves regular files only, follows no symbolic link inside a tree and refuses any path outside the lists.
`MaxSize` bounds one file (8 MiB by default) on both sides.

## Owners and modes

Each entry carries the file's mode and its owner and group by name (UIDs differ between installs). The standby, when
it runs as root, gives the file to the same names; a name it does not know (a systemd `DynamicUser`) leaves the file to
root, and systemd hands a dynamic user's state directory over at the service's next start.

## Snapshots

A file that a service keeps writing (an SQLite database in WAL mode) is listed in `Server.Snapshots` with a function
that returns a consistent copy (the SQLite online backup API). The manifest's sum is the snapshot's and the server keeps
the snapshot for the fetch that follows, so a busy database still converges. The standby removes the database's stale
`-wal`, `-shm` and `-journal` files when it writes the snapshot.

## Wire format (version 2)

```
GET /manifest                    {"version":2,"entries":[{path,sha256,mode,size,owner,group,dir,tree,snapshot}],"trees":[...],"release":"..."}
GET /file?path=<abs>&sha256=<s>  the file's bytes (a kept snapshot by its sum)
```

With `Server.Token` set, every request needs `Authorization: Bearer <token>`. `filesync.Token(pairKey)` derives the
token from the pair key with HMAC-SHA256; the key itself never goes on the wire. Mount the server on the pair-link
address only (WireGuard `ha0`), and let the firewall admit the peer's link address only.

## Standby side

```go
s := &filesync.Syncer{
    Source:   filesync.HTTPSource{Base: "http://<active link address>:<port>", Token: filesync.Token(pairKey)},
    Paths:    files,
    Trees:    trees,
    TrashDir: "/var/lib/<product>/ha/trash",
    OnChange: func(ctx context.Context, changed []string) error { return nil },
}
res, err := s.Pass(ctx) // errors.Is(err, filesync.ErrMassDelete): alert
```

## Releases

The files a product renders depend on its release. During a rolling upgrade one node runs the new release and the other
the old one, so a pass from the old active would put the files the upgraded standby just wrote back to the old
release's. Set `Release` on both sides (`Server.Release` names this node's release in the manifest, `Syncer.Release`
compares it with its own) and a pass copies nothing while they differ: it returns `filesync.ErrReleaseDiffers`. An
active that names no release (an older controller) counts as another release. Package filedata reports such a pass as
held (`LastPass.Held`), not failed: the standby stays caught up and eligible. The ePDG controller reads the release from
`sync.release_file` at each pass (the kit writes it at each install).
