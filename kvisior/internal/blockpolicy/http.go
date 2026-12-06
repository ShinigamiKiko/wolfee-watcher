package blockpolicy

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const Path = "/api/block-policies"

type Handler struct {
	Client      *Client
	Unavailable error
}

func InCluster() *Handler {
	cfg, err := rest.InClusterConfig()
	if path := os.Getenv("KUBECONFIG"); errors.Is(err, rest.ErrNotInCluster) && path != "" {
		cfg, err = loadKubeconfig(path)
	}
	if err != nil {
		return &Handler{Unavailable: err}
	}
	c, err := NewClient(cfg)
	return &Handler{Client: c, Unavailable: err}
}
func loadKubeconfig(path string) (*rest.Config, error) {
	paths := filepath.SplitList(path)
	for _, file := range paths {
		if file != "" {
			if _, err := os.Stat(file); err != nil {
				return nil, err
			}
		}
	}
	rules := &clientcmd.ClientConfigLoadingRules{Precedence: paths}
	config, err := rules.Load()
	if err != nil {
		return nil, err
	}
	return clientcmd.NewNonInteractiveClientConfig(*config, config.CurrentContext, &clientcmd.ConfigOverrides{}, rules).ClientConfig()
}

func response(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter, code int, msg string) {
	response(w, code, map[string]string{"error": msg})
}
func decode(w http.ResponseWriter, r *http.Request, target any) bool {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "expected application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		problem(w, 400, err.Error())
		return false
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		problem(w, 400, "expected a single JSON object")
		return false
	}
	return true
}
func kubeError(w http.ResponseWriter, err error) {
	status := 502
	var s apierrors.APIStatus
	if errors.As(err, &s) && s.Status().Code >= 400 && s.Status().Code < 600 {
		status = int(s.Status().Code)
	}
	problem(w, status, err.Error())
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Client == nil {
		problem(w, 503, "the Kubernetes API is unavailable on this Kvisior instance")
		return
	}
	switch {
	case r.URL.Path == Path+"/inventory/webhooks" && r.Method == http.MethodGet:
		items, err := h.Client.webhooks(r.Context())
		if err != nil {
			kubeError(w, err)
			return
		}
		response(w, http.StatusOK, items)
	case strings.HasPrefix(r.URL.Path, Path+"/managed/"):
		name := strings.TrimPrefix(r.URL.Path, Path+"/managed/")
		if len(validation.IsDNS1123Label(name)) != 0 {
			problem(w, 400, "invalid policy name")
			return
		}
		switch r.Method {
		case http.MethodGet:
			allowed, err := h.Client.canDelete(r.Context(), name)
			if err != nil {
				kubeError(w, err)
				return
			}
			patch, err := h.Client.canChange(r.Context(), name, "patch")
			if err != nil {
				kubeError(w, err)
				return
			}
			response(w, http.StatusOK, map[string]bool{"canDelete": allowed, "canPatch": patch})
		case http.MethodDelete:
			var seen policyVersion
			if !decode(w, r, &seen) {
				return
			}
			if seen.UID == "" || seen.ResourceVersion == "" {
				problem(w, 400, "policy UID and resourceVersion are required")
				return
			}
			if err := h.Client.deleteManaged(r.Context(), name, seen); err != nil {
				kubeError(w, err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			problem(w, 405, "method not allowed")
		}
	case r.URL.Path == Path && r.Method == "GET":
		data, err := h.Client.List(r.Context(), r.Header.Get("X-Acting-Role") == "admin")
		if err != nil {
			kubeError(w, err)
			return
		}
		response(w, 200, data)
	case r.URL.Path == Path && r.Method == "POST":
		var req struct {
			Selection
			Scope string `json:"scope"`
		}
		if !decode(w, r, &req) {
			return
		}
		switch {
		case req.Scope == "cluster" && req.Namespace == "":
			req.Namespace = "*"
		case (req.Scope == "namespace" || req.Scope == "") && len(validation.IsDNS1123Label(req.Namespace)) == 0:
			// A legacy named namespace is unambiguous. Global requests must be explicit.
		default:
			problem(w, 400, "choose cluster scope or provide a valid namespace name")
			return
		}
		pair, err := Build(req.Selection)
		if err != nil {
			problem(w, 400, err.Error())
			return
		}
		result, err := h.Client.Create(r.Context(), pair)
		if err != nil {
			kubeError(w, err)
			return
		}
		response(w, 201, result)
	case strings.HasPrefix(r.URL.Path, Path+"/") && r.Method == "PATCH":
		name := strings.TrimPrefix(r.URL.Path, Path+"/")
		if len(validation.IsDNS1123Label(name)) != 0 {
			problem(w, 400, "invalid policy name")
			return
		}
		var body struct {
			policyVersion
			Alerts *bool `json:"alerts"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Alerts == nil {
			problem(w, 400, "supply the alerts field")
			return
		}
		if body.UID == "" || body.ResourceVersion == "" {
			problem(w, 400, "policy UID and resourceVersion are required")
			return
		}
		updated, err := h.Client.Alerts(r.Context(), name, body.policyVersion, *body.Alerts)
		if err != nil {
			kubeError(w, err)
			return
		}
		response(w, http.StatusOK, updated)
	default:
		problem(w, 405, "method not allowed")
	}
}
