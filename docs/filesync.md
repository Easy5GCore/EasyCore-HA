# File sync

`filesync` copies a fixed list of files from the active node to the standby over the pair link. Run it as the standby's
`Follow` pass, every 30 seconds.

Active side: mount `filesync.Server{Paths: files}` on the link listener (the product authenticates the link). It serves
`GET /manifest` and `GET /file?path=...`, and only for paths in the allowlist.

Standby side:

```go
s := &filesync.Syncer{
    Source:   filesync.HTTPSource{Base: "http://<active link address>:<port>", Client: linkClient},
    Paths:    files,
    OnChange: func(ctx context.Context, changed []string) error { /* reload or re-render */ return nil },
}
go s.Run(ctx) // or call s.Pass(ctx) from ha.Data.Follow
```

A pass compares SHA-256 sums, fetches only the files that differ and writes them atomically with the active's mode.
Files are never deleted on the standby. A path outside the allowlist is ignored on both sides.
