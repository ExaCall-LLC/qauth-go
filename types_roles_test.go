package qauth

import (
	"encoding/json"
	"testing"
)

// An Owner's computed Admin roles (qAuth EXA-939) decode with their mark.
func TestMyOrgRolesViaOwnerDecode(t *testing.T) {
	var o MyOrg
	in := `{"id":"o","name":"ExaCall","role":"admin","isInternal":false,"levels":{},"roles":[{"id":"r1","name":"Customer admin","app":"qcdn","levelId":"l1","viaOwner":true},{"id":"r2","name":"Member"}]}`
	if err := json.Unmarshal([]byte(in), &o); err != nil {
		t.Fatal(err)
	}
	if len(o.Roles) != 2 || !o.Roles[0].ViaOwner || o.Roles[0].App != "qcdn" || o.Roles[1].ViaOwner {
		t.Fatalf("%+v", o.Roles)
	}
	var e Effective
	if err := json.Unmarshal([]byte(`{"app":"a","org":"o","roles":["Customer admin"],"viaOwner":["Customer admin"],"permissions":[],"orgPermissions":[]}`), &e); err != nil || len(e.ViaOwner) != 1 {
		t.Fatalf("%+v %v", e, err)
	}
}
