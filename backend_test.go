package qauth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
)

// The tenant API with a management token (EXA-1782), against the real qAuth
// handlers.
func TestBackendTenantAPI(t *testing.T) {
	ctx := context.Background()
	s := liveSeed(t)
	c := must(New(s.BaseURL))(t)
	backend, reader := c.WithToken(s.MgmtToken), c.WithToken(s.MgmtReadToken)
	status := func(err error, want int) {
		t.Helper()
		var e *Error
		if !errors.As(err, &e) || e.Status != want {
			t.Fatalf("want %d, got %v", want, err)
		}
	}

	made := must(backend.Orgs.Create(ctx, NewOrg{NewSubOrg: NewSubOrg{Name: "Go Backend Co", NoAdmin: true, ExternalID: "go-1"}}))(t)
	if !made.NoAdmin || made.Org.ID == "" {
		t.Fatalf("%+v", made)
	}
	id := made.Org.ID
	org := backend.Org(id)
	if got := must(backend.Orgs.ByExternalID(ctx, "go-1"))(t); got.ID != id {
		t.Fatalf("%+v", got)
	}
	if all := must(backend.Orgs.List(ctx))(t); !slices.ContainsFunc(all.Items, func(o Org) bool { return o.ID == id }) {
		t.Fatal("not listed")
	}
	if got := must(org.Rename(ctx, "Go Backend Ltd"))(t); got.Name != "Go Backend Ltd" {
		t.Fatalf("%+v", got)
	}
	must(org.SetExternalID(ctx, "go-2"))(t)
	if got := must(reader.Org(id).Get(ctx))(t); got.ExternalID != "go-2" {
		t.Fatalf("%+v", got)
	}

	perms := must(backend.Roles.Permissions(ctx, s.DeskAPI))(t)
	if !slices.ContainsFunc(perms.Items, func(p Permission) bool { return p.ID == s.DeskPermission && p.Key == "tickets:close" }) {
		t.Fatalf("%+v", perms.Items)
	}
	role := must(backend.Roles.Create(ctx, s.DeskAPI, RoleSpec{Name: "Go approver", Permissions: []string{s.DeskPermission}}))(t)
	if got := must(backend.Roles.Update(ctx, role.ID, RoleSpec{Name: "Go approvers", Permissions: []string{s.DeskPermission}}))(t); got.Name != "Go approvers" {
		t.Fatalf("%+v", got)
	}
	for _, orgID := range []string{"", id} {
		if rs := must(backend.Roles.List(ctx, s.DeskAPI, orgID))(t); !slices.ContainsFunc(rs.Items, func(r AppRole) bool { return r.ID == role.ID }) {
			t.Fatalf("%+v", rs.Items)
		}
	}
	if ls := must(backend.APILevels(ctx, s.DeskAPI))(t); !slices.ContainsFunc(ls.Items, func(l APILevel) bool { return l.ID == s.DeskLevel }) {
		t.Fatalf("%+v", ls.Items)
	}
	must(org.SetLevels(ctx, s.DeskAPI, []string{s.DeskLevel}))(t)
	if got := must(org.Levels(ctx))(t); !slices.Equal(got.Levels[s.DeskAPI], []string{s.DeskLevel}) {
		t.Fatalf("%+v", got)
	}
	if rs := must(org.GivableRoles(ctx))(t); !slices.ContainsFunc(rs, func(r GivableRole) bool { return r.ID == role.ID }) {
		t.Fatalf("%+v", rs)
	}

	added := must(org.Members.Add(ctx, NewMember{Email: "go-person@backend.test", RoleIDs: []string{role.ID}}))(t)
	userID := added.User.ID
	if ms := must(org.Members.List(ctx))(t); !slices.ContainsFunc(ms.Items, func(m Member) bool { return m.ID == userID }) {
		t.Fatalf("%+v", ms.Items)
	}
	check := func(q AccessQuery) *AccessCheck {
		t.Helper()
		q.OrgID, q.Permission = id, "tickets:close"
		return must(reader.CheckAccess(ctx, s.DeskAPI, q))(t)
	}
	for _, q := range []AccessQuery{{UserID: userID}, {Email: "go-person@backend.test"}} {
		if got := check(q); !got.Allowed || !slices.Contains(got.Permissions, "tickets:close") {
			t.Fatalf("%+v", got)
		}
	}
	if got := check(AccessQuery{UserID: "shop-member"}); got.Allowed || got.Deactivated || len(got.Permissions) != 0 {
		t.Fatalf("a person of another organization: %+v", got)
	}
	if got := must(org.Members.SetRoles(ctx, userID, nil))(t); !got.Updated {
		t.Fatalf("%+v", got)
	}
	if check(AccessQuery{UserID: userID}).Allowed {
		t.Fatal("allowed without the role")
	}
	if got := must(org.Assignments.Set(ctx, s.DeskAPI, userID, []string{role.ID}))(t); !got.Updated {
		t.Fatalf("%+v", got)
	}
	as := must(org.Assignments.List(ctx, s.DeskAPI))(t)
	if !slices.ContainsFunc(as.Items, func(p PersonRoles) bool { return p.UserID == userID && slices.Equal(p.RoleIDs, []string{role.ID}) }) {
		t.Fatalf("%+v", as.Items)
	}
	if got := must(org.Members.Remove(ctx, userID))(t); !got.Removed {
		t.Fatalf("%+v", got)
	}
	if check(AccessQuery{UserID: userID}).Allowed {
		t.Fatal("allowed after removal")
	}
	if err := backend.Roles.Remove(ctx, role.ID); err != nil {
		t.Fatal(err)
	}

	_, err := reader.Orgs.Create(ctx, NewOrg{NewSubOrg: NewSubOrg{Name: "No", NoAdmin: true}})
	status(err, http.StatusForbidden)
	_, err = reader.Roles.List(ctx, s.DeskAPI, "")
	status(err, http.StatusForbidden)
	_, err = reader.CheckAccess(ctx, s.DeskAPI, AccessQuery{OrgID: id})
	status(err, http.StatusUnprocessableEntity)

	inv := must(org.Invitations.Create(ctx, NewInvitation{Email: "go-invited@backend.test", Send: new(bool)}))(t)
	if inv.Sent || inv.AcceptURL == "" {
		t.Fatalf("%+v", inv)
	}
	if list := must(org.Invitations.List(ctx))(t); !slices.ContainsFunc(list.Items, func(i Invitation) bool { return i.ID == inv.Invitation.ID }) {
		t.Fatalf("%+v", list.Items)
	}
	if got := must(org.Invitations.Resend(ctx, inv.Invitation.ID, false))(t); got.AcceptURL == "" {
		t.Fatalf("%+v", got)
	}
	if err := org.Invitations.Revoke(ctx, inv.Invitation.ID); err != nil {
		t.Fatal(err)
	}

	if got := must(org.InviteFirstAdmin(ctx, "go-boss@backend.test", FirstAdminName("Boss")))(t); !got.Invited {
		t.Fatalf("%+v", got)
	}
	// resending and cancelling are for organizations with Owners: this
	// server's tenant has none, and says so as the typed error
	_, err = org.ResendFirstAdmin(ctx)
	status(err, http.StatusUnprocessableEntity)
	status(org.CancelFirstAdmin(ctx), http.StatusUnprocessableEntity)

	// child organizations need a level with one below it: the parent gets the
	// top one (what the docs' example does)
	must(org.SetLevels(ctx, s.DeskAPI, []string{s.DeskLevel}))(t)
	spec := NewSubOrg{Name: "Go Child", NoAdmin: true, ExternalID: "go-child"}
	child := must(org.SubOrgs.Create(ctx, spec, IdempotencyKey("go-child-1")))(t)
	if again := must(org.SubOrgs.Create(ctx, spec, IdempotencyKey("go-child-1")))(t); again.Org.ID != child.Org.ID {
		t.Fatalf("%+v %+v", child, again)
	}
	if subs := must(org.SubOrgs.List(ctx))(t); len(subs.Items) != 1 || subs.Items[0].ID != child.Org.ID {
		t.Fatalf("%+v", subs.Items)
	}
	if one := must(org.SubOrgs.ByExternalID(ctx, "go-child"))(t); one.ID != child.Org.ID {
		t.Fatalf("%+v", one)
	}
	_, err = org.SubOrgs.ByExternalID(ctx, "none")
	_, orgsErr := backend.Orgs.ByExternalID(ctx, "none")
	for _, err := range []error{err, orgsErr} {
		status(err, http.StatusNotFound)
		if e := (*Error)(nil); !errors.As(err, &e) || e.Code != "RESOURCE_NOT_FOUND" {
			t.Errorf("%v", err)
		}
	}

	// what would be dropped silently is refused here, before anything is sent
	for name, err := range map[string]error{
		"orgs, empty id":     second(backend.Orgs.ByExternalID(ctx, "")),
		"subOrgs, empty id":  second(org.SubOrgs.ByExternalID(ctx, "")),
		"a key on the admin": second(org.InviteFirstAdmin(ctx, "x@backend.test", IdempotencyKey("k"))),
		"a name on create":   second(org.SubOrgs.Create(ctx, spec, FirstAdminName("x"))),
		"an org key, empty":  second(c.WithKey(s.OrgKey).Org(s.Shop).SubOrgs.ByExternalID(ctx, "")),
	} {
		if e := (*Error)(nil); !errors.As(err, &e) || e.Code != CodeInvalidArgument || e.Status != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// second is the error of a call whose value does not matter.
func second[T any](_ T, err error) error { return err }
