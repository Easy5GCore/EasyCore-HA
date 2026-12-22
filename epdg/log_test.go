package epdg

import (
	"io"
	"log/slog"
	"net/netip"
)

type slogLogger = slog.Logger

func newDiscardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type netipAddr = netip.Addr

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
func ap2(t interface{ Fatal(...any) }, s string) netip.AddrPort {
	return netip.MustParseAddrPort(s)
}
