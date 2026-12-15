package qauth

import (
	"context"
	"testing"
)

// EXA-1160: an app sets a member's phone (saved unconfirmed), narrows the ways, and a person picks one.
func TestMemberPhoneAndSecondStepMethods(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"number": "+966501234821", "confirmed": false, "setBy": "app"})
	org := c.WithKey("qak_x").Org("o1")
	ph, err := org.Members.SetPhone(ctx, "u 1", "+966501234821")
	if err != nil || ph.Confirmed || ph.SetBy != "app" || ph.Number != "+966501234821" {
		t.Fatalf("%+v %v", ph, err)
	}
	if s := (*got)[0]; s.method != "PUT" || s.path != "/v1/orgs/o1/members/u 1/phone" || s.body["phone"] != "+966501234821" {
		t.Fatalf("%+v", s)
	}
	if _, err := org.Members.RemovePhone(ctx, "u 1"); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[1]; s.method != "DELETE" || s.path != "/v1/orgs/o1/members/u 1/phone" {
		t.Fatalf("%+v", s)
	}
	if _, err := org.Members.Add(ctx, NewMember{Email: "a@x.test", Phone: "+966501234821"}); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[2]; s.body["phone"] != "+966501234821" {
		t.Fatalf("add sends the phone: %+v", s)
	}
	if _, err := org.SetSecondStepMethods(ctx, []string{"sms", "email"}); err != nil {
		t.Fatal(err)
	}
	s := (*got)[3]
	if s.method != "PUT" || s.path != "/v1/orgs/o1/security" {
		t.Fatalf("%+v", s)
	}
	if _, has := s.body["mfaRequired"]; has {
		t.Fatalf("narrowing the ways must not touch the MFA switch: %+v", s.body)
	}
	if m, _ := s.body["secondStepMethods"].([]any); len(m) != 2 {
		t.Fatalf("%+v", s.body)
	}
	// nil goes back to whatever each app accepts: sent as null
	if _, err := org.SetSecondStepMethods(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[4]; s.body["secondStepMethods"] != nil {
		t.Fatalf("null expected: %+v", s.body)
	}
	pc, got2 := recordsServer(t, map[string]any{"preferred": "sms"})
	p := pc.As("tok")
	if err := p.Account.SetPreferred(ctx, "sms"); err != nil {
		t.Fatal(err)
	}
	if s := (*got2)[0]; s.method != "PUT" || s.path != "/v1/me/second-step/preferred" || s.body["method"] != "sms" {
		t.Fatalf("%+v", s)
	}
}
