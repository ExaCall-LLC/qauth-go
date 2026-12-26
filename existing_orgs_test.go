package qauth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// EXA-2603: what the existing-organization calls and a first admin without an
// email send.
func TestExistingOrgsAndWithoutInvitation(t *testing.T) {
	type call struct{ method, path, body string }
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.RequestURI(), string(raw)})
		w.Header().Set("Content-Type", "application/json")
		data := `{"orgId":"c1","invitationStatus":"not_sent"}`
		if r.URL.Path == "/v1/orgs/t1/existing-orgs/search" || r.URL.Path == "/tenant/orgs/t1/existing-orgs/search" {
			data = `[{"orgId":"c1","name":"Acme","canBringIn":true,"ownerEmailProven":true}]`
		}
		_, _ = w.Write([]byte(`{"success":true,"status":200,"data":` + data + `}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, WithAPIKey("qak_x"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	o := c.Org("t1")
	found, err := o.ExistingOrgs.Find(ctx, "sam@acme.test", "api-1")
	if err != nil || len(found) != 1 || !found[0].CanBringIn || found[0].OwnerEmailProven == nil || !*found[0].OwnerEmailProven {
		t.Fatalf("find: %+v %v", found, err)
	}
	if _, err := o.ExistingOrgs.BringIn(ctx, "c1", "api-1", []string{"l1"}); err != nil {
		t.Fatal(err)
	}
	named, err := o.SubOrgs.InviteFirstAdmin(ctx, "c1", "boss@x.test", WithoutInvitation())
	if err != nil || named.InvitationStatus != "not_sent" {
		t.Fatalf("named: %+v %v", named, err)
	}
	no := false
	if _, err := o.SubOrgs.Create(ctx, NewSubOrg{Name: "Acme", AdminEmail: "boss@x.test", SendInvitation: &no}); err != nil {
		t.Fatal(err)
	}
	b := c.WithToken("qak_tok")
	if _, err := b.Org("t1").ExistingOrgs.Find(ctx, "sam@acme.test", "api-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Org("c1").InviteFirstAdmin(ctx, "boss@x.test", WithoutInvitation()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Org("c1").SubOrgs.Create(ctx, NewSubOrg{Name: "x"}, WithoutInvitation()); err == nil {
		t.Fatal("create took the first-admin option")
	}
	want := []call{
		{"POST", "/v1/orgs/t1/existing-orgs/search", `{"api":"api-1","email":"sam@acme.test"}`},
		{"PUT", "/v1/orgs/t1/existing-orgs/c1/levels/api-1", `{"levelIds":["l1"]}`},
		{"POST", "/v1/orgs/t1/suborgs/c1/first-admin", `{"email":"boss@x.test","sendInvitation":false}`},
		{"POST", "/v1/orgs/t1/suborgs", `{"name":"Acme","adminEmail":"boss@x.test","sendInvitation":false}`},
		{"POST", "/tenant/orgs/t1/existing-orgs/search", `{"api":"api-1","email":"sam@acme.test"}`},
		{"POST", "/tenant/orgs/c1/admins", `{"email":"boss@x.test","sendInvitation":false}`},
	}
	if len(calls) != len(want) {
		t.Fatalf("calls: %+v", calls)
	}
	for i := range want {
		var got, exp any
		_ = json.Unmarshal([]byte(calls[i].body), &got)
		_ = json.Unmarshal([]byte(want[i].body), &exp)
		a, _ := json.Marshal(got)
		e, _ := json.Marshal(exp)
		if calls[i].method != want[i].method || calls[i].path != want[i].path || string(a) != string(e) {
			t.Errorf("call %d: %+v, want %+v", i, calls[i], want[i])
		}
	}
}
