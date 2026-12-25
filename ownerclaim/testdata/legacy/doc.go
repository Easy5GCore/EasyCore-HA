// Package legacy is a frozen copy of EasyDNS's internal/ownerclaim as it was
// before the protocol moved to the shared module (EasyDNS main 81e7208), the
// reference of the golden compatibility test. It differs from that code in
// one thing only: every random value comes from RandRead, so a test can fix
// it. It is not part of the module's API (testdata is not built).
package legacy

import "crypto/rand"

// RandRead is the source of every random value.
var RandRead = rand.Read
