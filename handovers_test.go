package qauth

import (
	"context"
	"testing"
)

// EXA-1100: the admin handover calls hit the right method, path and body.
func TestHandovers(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"handover": map[string]any{"id": "h1", "orgId": "o1", "newUserId": "u2", "newEmail": "n@x.test",
		"outgoing": []string{"u1"}, "outgoingEmails": []string{"a@x.test"}, "allAdmins": true, "then": "remove", "status": "pending",
		"startedAt": "2026-12-13T10:00:00Z", "expiresAt": "2026-12-20T10:00:00Z"}, "adminExisting": true, "invited": false})
	org := c.WithKey("qak_x").Org("o1")
	st, err := org.Handovers.Start(ctx, NewHandover{Email: "n@x.test", Then: HandoverRemove})
	if err != nil || st.Handover.ID != "h1" || st.Handover.Status != "pending" || st.Handover.ExpiresAt.IsZero() || !st.AdminExisting {
		t.Fatalf("%+v %v", st, err)
	}
	if s := (*got)[0]; s.method != "POST" || s.path != "/v1/orgs/o1/handovers" || s.body["email"] != "n@x.test" || s.body["then"] != "remove" {
		t.Fatalf("%+v", s)
	}
	if _, err := org.Handovers.Cancel(ctx, "h 1"); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[1]; s.method != "DELETE" || s.rawPath != "/v1/orgs/o1/handovers/h%201" {
		t.Fatalf("%+v", s)
	}
	cl, got2 := recordsServer(t, []map[string]any{{"id": "h1", "status": "pending"}})
	pg, err := cl.WithKey("qak_x").Org("o1").Handovers.List(ctx, true)
	if err != nil || len(pg.Items) != 1 || pg.Items[0].ID != "h1" {
		t.Fatalf("%+v %v", pg, err)
	}
	if s := (*got2)[0]; s.method != "GET" || s.path != "/v1/orgs/o1/handovers" || s.query.Get("status") != "open" {
		t.Fatalf("%+v", s)
	}
}
