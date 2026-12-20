package qauth

import (
	"encoding/json"
	"strings"
	"testing"
)

// Channels left out of a save are not sent, so the server keeps what is saved;
// "" is sent as the default.
func TestSessionSettingsChannelsAreSentOnlyWhenSet(t *testing.T) {
	raw, _ := json.Marshal(SessionSettings{EmailChannel: "c1"})
	if strings.Contains(string(raw), `"channels"`) {
		t.Fatalf("channels sent although not set: %s", raw)
	}
	o, empty := "o1", ""
	raw, _ = json.Marshal(SessionSettings{Channels: &SessionChannels{OTP: &o}})
	if !strings.Contains(string(raw), `"channels":{"otp":"o1"}`) {
		t.Fatalf("a kind left out is not sent: %s", raw)
	}
	raw, _ = json.Marshal(SessionSettings{Channels: &SessionChannels{Email: &empty}})
	if !strings.Contains(string(raw), `"channels":{"email":""}`) {
		t.Fatalf("a pointer to the empty string clears the kind: %s", raw)
	}
	var in SessionSettings
	if err := json.Unmarshal([]byte(`{"channels":{"email":"e","sms":"s","whatsapp":"w","otp":"o"}}`), &in); err != nil || in.Channels == nil || in.Channels.WhatsApp == nil || *in.Channels.WhatsApp != "w" {
		t.Fatalf("read: %+v %v", in.Channels, err)
	}
}
