package selfregister

import (
	"context"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	clientadmissionv1 "k8s.io/client-go/kubernetes/typed/admissionregistration/v1"
)

type recordingRegistrationClient struct {
	kubernetes.Interface
	clientadmissionv1.AdmissionregistrationV1Interface
	configurations *recordingWebhookConfigurations
}

func (c *recordingRegistrationClient) AdmissionregistrationV1() clientadmissionv1.AdmissionregistrationV1Interface {
	return c
}

func (c *recordingRegistrationClient) ValidatingWebhookConfigurations() clientadmissionv1.ValidatingWebhookConfigurationInterface {
	return c.configurations
}

type recordingWebhookConfigurations struct {
	clientadmissionv1.ValidatingWebhookConfigurationInterface
	created *admissionv1.ValidatingWebhookConfiguration
}

func (c *recordingWebhookConfigurations) Create(
	_ context.Context,
	cfg *admissionv1.ValidatingWebhookConfiguration,
	_ metav1.CreateOptions,
) (*admissionv1.ValidatingWebhookConfiguration, error) {
	c.created = cfg
	return cfg, nil
}

func TestRegisterUsesNoneOnDryRunSideEffects(t *testing.T) {
	configurations := &recordingWebhookConfigurations{}
	client := &recordingRegistrationClient{configurations: configurations}
	if err := Register(context.Background(), client, []byte("test-ca")); err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	cfg := configurations.created
	if cfg == nil {
		t.Fatal("Register() did not create a webhook configuration")
	}
	if len(cfg.Webhooks) == 0 {
		t.Fatal("Register() created no webhooks")
	}
	for _, hook := range cfg.Webhooks {
		if hook.SideEffects == nil {
			t.Errorf("webhook %q has nil SideEffects", hook.Name)
			continue
		}
		if got, want := *hook.SideEffects, admissionv1.SideEffectClassNoneOnDryRun; got != want {
			t.Errorf("webhook %q SideEffects = %q, want %q", hook.Name, got, want)
		}
	}
}
