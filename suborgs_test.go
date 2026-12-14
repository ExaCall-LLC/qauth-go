package qauth

import (
	"context"
	"testing"
)

// EXA-1136: a child needs no AdminEmail, and is found by ExternalID.
func TestSubOrgsAdminOptionalAndByExternalID(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"org": map[string]any{"id": "c1", "name": "Acme", "externalId": "x-1"}, "adminExisting": false, "noAdmin": true})
	org := c.WithKey("qak_x").Org("p1")
	out, err := org.SubOrgs.Create(ctx, NewSubOrg{Name: "Acme", ExternalID: "x-1"}, IdempotencyKey("k1"))
	if err != nil || out.Org.ID != "c1" || out.Invited {
		t.Fatalf("%+v %v", out, err)
	}
	if s := (*got)[0]; s.method != "POST" || s.path != "/v1/orgs/p1/suborgs" || s.body["name"] != "Acme" {
		t.Fatalf("%+v", s)
	} else if _, has := s.body["adminEmail"]; has {
		t.Fatalf("adminEmail is left out of the body: %+v", s.body)
	}
	cl, got2 := recordsServer(t, []map[string]any{{"id": "c1", "externalId": "x 1"}})
	pg, err := cl.WithKey("qak_x").Org("p1").SubOrgs.ByExternalID(ctx, "x 1")
	if err != nil || len(pg.Items) != 1 || pg.Items[0].ID != "c1" {
		t.Fatalf("%+v %v", pg, err)
	}
	if s := (*got2)[0]; s.method != "GET" || s.path != "/v1/orgs/p1/suborgs" || s.query.Get("externalId") != "x 1" {
		t.Fatalf("%+v", s)
	}
}
