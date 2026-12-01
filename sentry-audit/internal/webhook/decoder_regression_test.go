package webhook

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
)

func TestHandleEventsPreservesSourceIPs(t *testing.T) {
	want := []string{"192.0.2.10", "2001:db8::10"}
	body := marshalAdmissionReview(t, testAdmissionReview(nil))
	var document map[string]any
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatalf("unmarshal AdmissionReview fixture: %v", err)
	}
	request, ok := document["request"].(map[string]any)
	if !ok {
		t.Fatal("AdmissionReview fixture has no request object")
	}
	request["sourceIPs"] = want
	body, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal AdmissionReview with sourceIPs: %v", err)
	}

	effects := &recordingAdmissionEffects{}
	h := NewHandler(effects, nil)
	recorder := httptest.NewRecorder()
	httpRequest := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(body))

	h.HandleEvents(recorder, httpRequest)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body = %s", recorder.Code, http.StatusOK, recorder.Body.String())
	}
	if len(effects.stored) != 1 {
		t.Fatalf("stored %d event(s), want 1", len(effects.stored))
	}
	if got := effects.stored[0].SourceIPs; !reflect.DeepEqual(got, want) {
		t.Errorf("SourceIPs = %v, want %v", got, want)
	}
}

func TestDecodeKindRecognizesPodProxy(t *testing.T) {
	tests := []struct {
		name         string
		resourceKind string
		subResource  string
	}{
		{name: "subresource", resourceKind: "PodProxyOptions", subResource: "proxy"},
		{name: "request kind fallback", resourceKind: "PodProxyOptions"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := decodeKind(admissionv1.Connect, tc.resourceKind, tc.subResource)
			if want := EventKind("proxy"); got != want {
				t.Errorf("decodeKind() = %q, want %q", got, want)
			}
		})
	}
}
