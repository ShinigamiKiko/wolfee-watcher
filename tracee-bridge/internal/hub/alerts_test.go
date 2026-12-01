package hub

import "testing"

func TestDecodeAlertEventLegacyAndCurrentIDs(t *testing.T) {
	for _, tt := range []struct{ raw, want string }{
		{`{"id":9007199254740993,"node":"node-a"}`, "9007199254740993"},
		{`{"id":"current-id","node":"node-b"}`, "current-id"},
		{`{"id":null}`, ""},
	} {
		event, err := decodeAlertEvent([]byte(tt.raw))
		if err != nil || event.ID != tt.want {
			t.Fatalf("decode %s: event=%+v err=%v", tt.raw, event, err)
		}
	}
	if _, err := decodeAlertEvent([]byte(`{"id":{}}`)); err == nil {
		t.Fatal("object id must be rejected")
	}
}
