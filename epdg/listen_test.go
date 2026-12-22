package epdg

import "testing"

// TestParseBpftoolNetReal: the shape `bpftool net -j` prints on an ePDG host
// with the ePDG running (native XDP on the transit NIC, tcx on the xfrm
// interface).
func TestParseBpftoolNetReal(t *testing.T) {
	out := `[{"xdp":[{"devname":"ens19","ifindex":3,"mode":"driver","id":358}],"tc":[{"devname":"vc-xfrm0","ifindex":6,"kind":"tcx/ingress","name":"tc_gtpu_encap_func","prog_id":359,"prog_flags":[],"link_id":9,"link_flags":[]}],"flow_dissector":[],"netfilter":[]}]`
	b, err := parseBpftoolNet(out)
	if err != nil || !b.xdp["ens19"] || !b.tcx["vc-xfrm0"] || b.xdp["vc-xfrm0"] || b.tcx["ens19"] {
		t.Fatalf("%+v %v", b, err)
	}
	empty, err := parseBpftoolNet(`[{"xdp":[],"tc":[],"flow_dissector":[],"netfilter":[]}]`)
	if err != nil || len(empty.xdp)+len(empty.tcx) != 0 {
		t.Fatalf("%+v %v", empty, err)
	}
}
