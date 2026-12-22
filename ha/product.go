package ha

import "github.com/Easy5GCore/EasyCore-HA/hanode"

// identityDomain separates the identity hashes of different products
// ("<product>-ha-identity-v1"; EasyOpen5GS keeps the hash it had).
var identityDomain string

func init() {
	hanode.OnConfigure(func(p hanode.Product) {
		StateFile = "/var/lib/" + p.Name + "/ha/state.json"
		AuditFile = "/var/lib/" + p.Name + "/ha/audit.log"
		FaultMarker = hanode.RunDir + "/fault-exit"
		PairKeyFile = "/etc/" + p.Name + "/ha/pair.key"
		LegacyFenceFile = "/etc/" + p.Name + "/ha/fence.yaml"
		ControlSocket = hanode.RunDir + "/control.sock"
		StatusFile = hanode.RunDir + "/status.json"
		identityDomain = p.Name + "-ha-identity-v1"
	})
}
