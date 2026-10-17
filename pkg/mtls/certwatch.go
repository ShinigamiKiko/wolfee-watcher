package mtls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sync/atomic"
	"time"
)

const (
	renewBefore1h = 1 * time.Hour
)

func certServerAddr() string {
	if v := os.Getenv("CERT_SERVER_ADDR"); v != "" {
		return v
	}
	return "https://" + ServiceHost("cert-server", 8090)
}

func saToken() (string, error) {
	b, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return "", fmt.Errorf("certwatch: read SA token: %w", err)
	}
	return string(bytes.TrimSpace(b)), nil
}

type issuedCert struct {
	Cert      string `json:"cert"`
	Key       string `json:"key"`
	CA        string `json:"ca"`
	ExpiresAt string `json:"expires_at"`
}

func fetchCert(ctx context.Context, svc ServiceType) (*issuedCert, error) {
	token, err := saToken()
	if err != nil {
		return nil, err
	}

	body, err := json.Marshal(map[string]string{
		"service": string(svc),
		"token":   token,
	})
	if err != nil {
		return nil, fmt.Errorf("certwatch: marshal request: %w", err)
	}

	addr := certServerAddr()
	parsed, err := url.Parse(addr)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, fmt.Errorf("certwatch: cert-server address must be HTTPS")
	}
	caPEM, err := os.ReadFile(os.Getenv(EnvCAFile))
	if err != nil {
		return nil, fmt.Errorf("certwatch: read CA for cert-server: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("certwatch: parse CA for cert-server")
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			// VerifyConnection performs the complete CA, hostname, and usage
			// validation below while allowing the service-issued certificate to
			// rotate without relying on the default verifier's state.
			InsecureSkipVerify: true, // #nosec G402 -- verified explicitly below
			MinVersion:         tls.VersionTLS13,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return fmt.Errorf("certwatch: cert-server presented no certificate")
				}
				opts := x509.VerifyOptions{
					Roots:         pool,
					DNSName:       parsed.Hostname(),
					KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
					Intermediates: x509.NewCertPool(),
				}
				for _, cert := range cs.PeerCertificates[1:] {
					opts.Intermediates.AddCert(cert)
				}
				_, err := cs.PeerCertificates[0].Verify(opts)
				return err
			},
		}},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr+"/issue", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("certwatch: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("certwatch: POST /issue: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("certwatch: cert-server returned %d", resp.StatusCode)
	}

	var ic issuedCert
	if err := json.NewDecoder(resp.Body).Decode(&ic); err != nil {
		return nil, fmt.Errorf("certwatch: decode response: %w", err)
	}
	return &ic, nil
}

type CertHolder struct {
	svc  ServiceType
	cert atomic.Pointer[tls.Certificate]
	ca   atomic.Pointer[[]byte]
}

func NewCertHolder(ctx context.Context, svc ServiceType) (*CertHolder, error) {
	h := &CertHolder{svc: svc}

	var ic *issuedCert
	var err error
	for attempt := 1; attempt <= 15; attempt++ {
		ic, err = fetchCert(ctx, svc)
		if err == nil {
			break
		}
		slog.Warn("cert_server_not_ready", "component", "mtls/certwatch", "attempt", attempt, "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	if err != nil {
		return nil, fmt.Errorf("certwatch: initial cert fetch: %w", err)
	}
	if err := h.store(ic); err != nil {
		return nil, err
	}
	slog.Info("cert_issued", "component", "mtls/certwatch", "service", svc, "expires_at", ic.ExpiresAt)

	go h.renewLoop(ctx, ic.ExpiresAt)
	return h, nil
}

func (h *CertHolder) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := h.cert.Load()
	if c == nil {
		return nil, fmt.Errorf("certwatch: no certificate loaded")
	}
	return c, nil
}

func (h *CertHolder) GetClientCertificate(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return h.GetCertificate(nil)
}

func (h *CertHolder) CA() []byte {
	if p := h.ca.Load(); p != nil {
		return *p
	}
	return nil
}

func (h *CertHolder) store(ic *issuedCert) error {
	tlsCert, err := tls.X509KeyPair([]byte(ic.Cert), []byte(ic.Key))
	if err != nil {
		return fmt.Errorf("certwatch: parse cert/key pair: %w", err)
	}
	h.cert.Store(&tlsCert)
	ca := []byte(ic.CA)
	h.ca.Store(&ca)
	return nil
}

func (h *CertHolder) renewLoop(ctx context.Context, firstExpiry string) {
	expiryStr := firstExpiry
	for {
		expiry, err := time.Parse(time.RFC3339, expiryStr)
		if err != nil {
			slog.Warn("cert_expiry_invalid", "component", "mtls/certwatch", "expiry", expiryStr, "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Minute):
				expiry = time.Now().Add(renewBefore1h)
			}
		}

		sleepUntil := expiry.Add(-renewBefore1h)
		waitDur := time.Until(sleepUntil)
		if waitDur < 0 {
			waitDur = 0
		}

		slog.Info("cert_renewal_scheduled", "component", "mtls/certwatch", "service", h.svc, "renew_in", waitDur.Round(time.Second))

		select {
		case <-ctx.Done():
			slog.Info("cert_renewal_stopped", "component", "mtls/certwatch", "service", h.svc)
			return
		case <-time.After(waitDur):
		}

		for attempt := 1; ; attempt++ {
			ic, err := fetchCert(ctx, h.svc)
			if err != nil {
				backoff := time.Duration(attempt*attempt) * 10 * time.Second
				if backoff > 5*time.Minute {
					backoff = 5 * time.Minute
				}
				slog.Warn("cert_renew_failed", "component", "mtls/certwatch", "attempt", attempt, "error", err, "backoff", backoff)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
					continue
				}
			}
			if err := h.store(ic); err != nil {
				slog.Error("cert_store_failed", "component", "mtls/certwatch", "error", err)
			} else {
				slog.Info("cert_renewed", "component", "mtls/certwatch", "service", h.svc, "expires_at", ic.ExpiresAt)
				expiryStr = ic.ExpiresAt
			}
			break
		}
	}
}

func ListenAuto(ctx context.Context, addr string, handler http.Handler, svc ServiceType, permissive bool) error {
	if os.Getenv("CERT_SERVER_ADDR") == "" {
		if v := os.Getenv("MTLS_REQUIRED"); (v == "1" || v == "true" || v == "TRUE") && os.Getenv("MTLS_CA_FILE") == "" {
			return fmt.Errorf("mtls: MTLS_REQUIRED set but no CERT_SERVER_ADDR/MTLS_CA_FILE configured - refusing to serve plaintext")
		}
		if permissive {
			return ListenPermissive(ctx, addr, handler)
		}
		return Listen(ctx, addr, handler)
	}

	h, err := NewCertHolder(ctx, svc)
	if err != nil {
		return fmt.Errorf("certwatch: %w", err)
	}
	return ListenWithHolder(ctx, addr, handler, h, permissive)
}
