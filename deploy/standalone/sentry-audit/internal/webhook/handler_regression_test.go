package webhook

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type recordingAdmissionEffects struct {
	stored     []AuditEvent
	evaluated  []AuditEvent
	forwarded  int
	forwardErr error
}

func (r *recordingAdmissionEffects) Push(ev AuditEvent) {
	r.stored = append(r.stored, ev)
}

func (r *recordingAdmissionEffects) Evaluate(ev AuditEvent) {
	r.evaluated = append(r.evaluated, ev)
}

func (r *recordingAdmissionEffects) Forward(_ []json.RawMessage) error {
	r.forwarded++
	return r.forwardErr
}

func testAdmissionReview(dryRun *bool) *admissionv1.AdmissionReview {
	return &admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "admission.k8s.io/v1",
			Kind:       "AdmissionReview",
		},
		Request: &admissionv1.AdmissionRequest{
			UID:       "admission-uid",
			Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
			Resource:  metav1.GroupVersionResource{Version: "v1", Resource: "pods"},
			Name:      "demo-pod",
			Namespace: "prod",
			Operation: admissionv1.Create,
			UserInfo: authenticationv1.UserInfo{
				Username: "developer",
				Groups:   []string{"developers"},
			},
			DryRun: dryRun,
		},
	}
}

func TestAdmissionAnnotationMatchesForwardedID(t *testing.T) {
	effects := &recordingAdmissionEffects{}
	h := NewHandler(effects, nil)
	h.SetForwarder(effects)
	w := httptest.NewRecorder()
	h.HandlePolicy(w, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(marshalAdmissionReview(t, testAdmissionReview(nil)))))
	var result admissionv1.AdmissionReview
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Response == nil || len(effects.stored) != 1 || effects.forwarded != 1 {
		t.Fatalf("admission failed: %v %d", err, w.Code)
	}
	if id := result.Response.AuditAnnotations["event-id"]; id == "" || id != effects.stored[0].ID || effects.stored[0].Allowed != nil {
		t.Fatalf("incorrect correlation or premature admission outcome: %+v", result.Response)
	}
}

func marshalAdmissionReview(t *testing.T, review *admissionv1.AdmissionReview) []byte {
	t.Helper()
	body, err := json.Marshal(review)
	if err != nil {
		t.Fatalf("marshal AdmissionReview: %v", err)
	}
	return body
}

func TestHandleAdmissionServerSideDryRunHasNoSideEffects(t *testing.T) {
	dryRun := true
	body := marshalAdmissionReview(t, testAdmissionReview(&dryRun))
	tests := []struct {
		name   string
		path   string
		handle func(*Handler, http.ResponseWriter, *http.Request)
	}{
		{name: "policy", path: "/validate", handle: (*Handler).HandlePolicy},
		{name: "events", path: "/events", handle: (*Handler).HandleEvents},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			effects := &recordingAdmissionEffects{}
			h := NewHandler(effects, nil)
			h.SetEvaluator(effects)
			h.SetForwarder(effects)
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewReader(body))

			tc.handle(h, recorder, request)

			if len(effects.stored) != 0 {
				t.Errorf("server-side dry-run stored %d event(s), want 0", len(effects.stored))
			}
			if len(effects.evaluated) != 0 {
				t.Errorf("server-side dry-run evaluated %d event(s), want 0", len(effects.evaluated))
			}
			if effects.forwarded != 0 {
				t.Errorf("server-side dry-run forwarded %d batch(es), want 0", effects.forwarded)
			}
			if recorder.Code != http.StatusOK {
				t.Errorf("status = %d, want %d; body = %s", recorder.Code, http.StatusOK, recorder.Body.String())
			}
			var response admissionv1.AdmissionReview
			if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
				t.Fatalf("decode AdmissionReview response: %v", err)
			}
			if response.Response == nil {
				t.Fatal("AdmissionReview response is nil")
			}
			if response.Response.UID != "admission-uid" || !response.Response.Allowed {
				t.Errorf("dry-run response = %+v, want original UID and allowed=true", response.Response)
			}
		})
	}
}

func TestHandleEventsReturnsServiceUnavailableWhenForwarderFails(t *testing.T) {
	effects := &recordingAdmissionEffects{forwardErr: errors.New("forwarding unavailable")}
	h := NewHandler(effects, nil)
	h.SetForwarder(effects)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(marshalAdmissionReview(t, testAdmissionReview(nil))))

	h.HandleEvents(recorder, request)

	if effects.forwarded != 1 {
		t.Fatalf("forwarder called %d time(s), want 1", effects.forwarded)
	}
	if recorder.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d; body = %s", recorder.Code, http.StatusServiceUnavailable, recorder.Body.String())
	}
}
