# Integrating the module

A product links the module into its agent and implements two interfaces from package `ha`.

## 1. Implement `ha.Network`

`ha.Network` applies a role to the host: it reads the routing view (`Routing`), reports service health (`Health`),
creates or removes the egress guard (`Guard`), and activates, standbys, releases or kills the service
(`Activate`, `Standby`, `Release`, `Kill`). Every method that changes the host must check `ha.Permit(ctx)` before each
change and stop at the first refusal. The controller cancels that permission when it abandons an action.

`Routing` returns an `ha.Routing`: the LSDB, the floating address set, the local floating addresses and the transit
designated router. Build the LSDB with `ospfview.ParseLSDB(routerJSON, networkJSON)` from vtysh output.

## 2. Provide `ha.Data`

For a product with MariaDB or MongoDB, use `hadb`:

```go
db := hadb.New(node, hadb.Deps{
    Store: mySecretStore, // anything with Put and Get; optional
    Log:   logger,        // *slog.Logger, slog.Default() when nil
})
```

`hadb.SecretStore` is a two-method interface (`Put`, `Get`) that the product passes in. The module does not depend on
any secret store implementation. Logging uses `log/slog`; pass a `*slog.Logger` in `ha.Config.Log` and `hadb.Deps.Log`.

A product without a database implements `ha.Data` with `filesync` (see [filesync.md](filesync.md)).

## 3. Build and run the controller

```go
actions, _ := ha.NewActions(network, data)
c, err := ha.New(ha.Config{Node: node, Key: pairKey, Actions: actions, Log: logger}) // zero fields get defaults
go func() { _ = c.Run(ctx) }()
```

The controller serves its own control socket (`ha.Config.ControlSocket`, by default `ha.ControlSocket`). The
product's CLI and API call it with `hactl.Control` (`Status`, `Switchover`, `Force`, `Maintenance`).

## 4. Pairing stays in the product

Creating, joining, adopting and dissolving a pair (keys, link addresses, FRR and unit files, first seed) is product
work. The module provides `hanode` for the identity file and `(*hadb.DB).Install` and the `Render*` helpers for the database
side.

## Paths and names

Version 0.1.0 keeps the file locations and unit names it was extracted with (`/etc/easyopen5gs/...`,
`/var/lib/easyopen5gs/ha/...`, `easyopen5gs-ha-*`) as constants in `ha`, `hanode`, `hadb` and `hactl`, so a product
already deployed upgrades in place. They become configurable when a second product links the module.

## Versioning

Pin a module version. The heartbeat carries a protocol version, and a controller-only upgrade needs no switchover.
