package hanode

import "testing"

func TestProductWithoutDatabase(t *testing.T) {
	saved := Current()
	t.Cleanup(func() {
		if err := Configure(saved); err != nil {
			t.Fatal(err)
		}
	})
	if err := Configure(Product{Name: "epdg", Display: "ePDG"}); err != nil {
		t.Fatalf("a product without a database is valid: %v", err)
	}
	if ActiveMarker != "/run/epdg/ha/active" || ActiveTarget != "epdg-ha-active.target" || Path != "/etc/epdg/node.yaml" {
		t.Errorf("paths: %s %s %s", ActiveMarker, ActiveTarget, Path)
	}
	if got := Current(); len(got.Databases) != 0 || got.Mongo {
		t.Errorf("current %+v", got)
	}
	// MongoDB without a MariaDB app database stays invalid, as do bad names.
	for _, bad := range []Product{{Name: "epdg", Display: "ePDG", Mongo: true}, {Name: "epdg", Display: "ePDG", Databases: []string{"a;b"}}, {Name: "epdg"}} {
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
