package qauth

import (
	"context"
	"testing"
)

// EXA-1159: the backend's verification calls hit the right method, path and body.
func TestBackendVerifications(t *testing.T) {
	ctx := context.Background()
	c, got := recordsServer(t, map[string]any{"id": "ver_1", "requestId": "ver_1", "via": "whatsapp", "verdict": "wrong_code", "status": "invalid", "triesLeft": 4})
	b := c.WithToken("qak_mgmt")
	st, err := b.StartVerification(ctx, StartVerificationOptions{To: "+966512345678", Via: "whatsapp", App: "Voice AI Agent"})
	if err != nil || st.ID != "ver_1" || st.Via != "whatsapp" {
		t.Fatalf("%+v %v", st, err)
	}
	if s := (*got)[0]; s.method != "POST" || s.path != "/v1/verifications" || s.body["to"] != "+966512345678" || s.body["via"] != "whatsapp" || s.body["app"] != "Voice AI Agent" || s.body["template"] != nil {
		t.Fatalf("%+v", s)
	}
	if _, err := b.ResendVerification(ctx, "ver 1", "sms"); err != nil {
		t.Fatal(err)
	}
	if s := (*got)[1]; s.method != "POST" || s.rawPath != "/v1/verifications/ver%201/resend" || s.body["via"] != "sms" {
		t.Fatalf("%+v", s)
	}
	r, err := b.CheckVerification(ctx, "ver_1", "123456")
	if err != nil || r.Verdict != VerdictWrongCode || r.TriesLeft != 4 {
		t.Fatalf("%+v %v", r, err)
	}
	if s := (*got)[2]; s.path != "/v1/verifications/ver_1/check" || s.body["code"] != "123456" {
		t.Fatalf("%+v", s)
	}
}
