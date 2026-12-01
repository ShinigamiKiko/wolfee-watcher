package webhook

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"

	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
)

var (
	scheme       = runtime.NewScheme()
	deserializer = serializer.NewCodecFactory(scheme).UniversalDeserializer()
)

type EventStore interface {
	Push(AuditEvent)
}

type EventReader interface {
	GetSince(since string) (EventPage, error)
}

type EventPage struct {
	Events []AuditEvent `json:"events"`
	LastID string       `json:"lastId"`
}

type eventForwarder interface {
	Forward(actor string, events []json.RawMessage)
}

type Handler struct {
	store     EventStore
	reader    EventReader
	forwarder eventForwarder
}

func NewHandler(s EventStore, r EventReader) *Handler {
	return &Handler{store: s, reader: r}
}

func (h *Handler) SetForwarder(f eventForwarder) { h.forwarder = f }

func (h *Handler) Emit(ev AuditEvent) {
	h.store.Push(ev)
	if h.forwarder != nil {
		if raw, err := json.Marshal(ev); err == nil {
			h.forwarder.Forward(ev.User, []json.RawMessage{raw})
		}
	}
}

func (h *Handler) HandlePolicy(w http.ResponseWriter, r *http.Request) {
	h.handleAdmission(w, r)
}

func (h *Handler) HandleEvents(w http.ResponseWriter, r *http.Request) {
	h.handleAdmission(w, r)
}

func (h *Handler) handleAdmission(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}

	var review admissionv1.AdmissionReview
	if _, _, err := deserializer.Decode(body, nil, &review); err != nil {
		if jsonErr := json.Unmarshal(body, &review); jsonErr != nil {
			slog.Warn("admission_decode_failed", "component", "sentry-audit/webhook", "error", err)
			http.Error(w, "decode error", http.StatusBadRequest)
			return
		}
	}

	req := review.Request
	if req == nil {
		http.Error(w, "empty request", http.StatusBadRequest)
		return
	}

	ev := fromAdmissionRequest(req)
	h.Emit(ev)
	slog.Debug("admission_reviewed", "component", "sentry-audit/webhook", "kind", ev.Kind, "ns", ev.Namespace, "name", ev.Name, "user", ev.User)

	resp := &admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview"},
		Response: &admissionv1.AdmissionResponse{
			UID:              req.UID,
			Allowed:          true,
			AuditAnnotations: map[string]string{EventIDAnnotation: ev.ID},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (h *Handler) HandleGetEvents(w http.ResponseWriter, r *http.Request) {
	since := r.URL.Query().Get("since")
	if since == "" {
		since = "0"
	}
	page, err := h.reader.GetSince(since)
	if err != nil {
		slog.Error("events_query_failed", "component", "sentry-audit/webhook", "error", err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	json.NewEncoder(w).Encode(page)
}
