package blockpolicy

import (
	"context"
	"net/url"

	admission "k8s.io/api/admissionregistration/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Return the matching configuration. Certificates, URL credentials, and arbitrary metadata stay out of the UI response.
type webhookView struct {
	Name              string                         `json:"name"`
	Handler           string                         `json:"handler"`
	Rules             []admission.RuleWithOperations `json:"rules"`
	NamespaceSelector *meta.LabelSelector            `json:"namespaceSelector,omitempty"`
	ObjectSelector    *meta.LabelSelector            `json:"objectSelector,omitempty"`
	Conditions        []admission.MatchCondition     `json:"conditions,omitempty"`
	FailurePolicy     *admission.FailurePolicyType   `json:"failurePolicy,omitempty"`
	MatchPolicy       *admission.MatchPolicyType     `json:"matchPolicy,omitempty"`
}

type webhookConfig struct {
	Name     string        `json:"name"`
	Webhooks []webhookView `json:"webhooks"`
}

func (c *Client) webhooks(ctx context.Context) ([]webhookConfig, error) {
	list, err := c.admissions.ValidatingWebhookConfigurations().List(ctx, meta.ListOptions{})
	if err != nil {
		return nil, err
	}
	configs := make([]webhookConfig, 0, len(list.Items))
	for _, item := range list.Items {
		cfg := webhookConfig{Name: item.Name, Webhooks: make([]webhookView, 0, len(item.Webhooks))}
		for _, w := range item.Webhooks {
			handler := ""
			if svc := w.ClientConfig.Service; svc != nil {
				handler = svc.Namespace + "/" + svc.Name
			} else if u := w.ClientConfig.URL; u != nil {
				if endpoint, err := url.Parse(*u); err == nil {
					handler = endpoint.Host
				}
			}
			cfg.Webhooks = append(cfg.Webhooks, webhookView{Name: w.Name, Handler: handler, Rules: w.Rules, NamespaceSelector: w.NamespaceSelector, ObjectSelector: w.ObjectSelector, Conditions: w.MatchConditions, FailurePolicy: w.FailurePolicy, MatchPolicy: w.MatchPolicy})
		}
		configs = append(configs, cfg)
	}
	return configs, nil
}
