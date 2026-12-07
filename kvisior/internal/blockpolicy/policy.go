package blockpolicy

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	admission "k8s.io/api/admissionregistration/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"
)

//go:embed catalog.json
var catalogJSON []byte

// Old managed policies carry these messages in their validations and audit annotations.
//
//go:embed legacy-messages.json
var legacyJSON []byte

var legacyMessages map[string]string

type rule struct {
	Name, CIS, Container, Expr, PodGuard string
	Linux                                bool
	Lists                                []string
}

var catalog struct {
	Groups []struct{ Keys []string }
	Rules  map[string]rule
}

func init() {
	if err := json.Unmarshal(legacyJSON, &legacyMessages); err != nil {
		panic(err)
	}
	if err := json.Unmarshal(catalogJSON, &catalog); err != nil {
		panic(err)
	}
}

const (
	managedKey = "app.kubernetes.io/managed-by"
	manager    = "wolfee-block-policy"
	scopeKey   = "wolfee-watcher.io/policy-namespace"
	intentKey  = "wolfee-watcher.io/block-policy"
	alertKey   = "block-policy-alert"
	apiVersion = "admissionregistration.k8s.io/v1"
)

type ImageFilter struct {
	Mode     string   `json:"mode"`
	Patterns []string `json:"patterns"`
}
type Selection struct {
	Name      string       `json:"name"`
	Namespace string       `json:"namespace"`
	Mode      string       `json:"mode"`
	Rules     []string     `json:"rules"`
	CIS       bool         `json:"cis"`
	Alerts    bool         `json:"alerts"`
	Images    *ImageFilter `json:"images,omitempty"`
}
type Pair struct {
	Policy  *admission.ValidatingAdmissionPolicy        `json:"policy"`
	Binding *admission.ValidatingAdmissionPolicyBinding `json:"binding"`
}

var maskHost = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*|\[[0-9a-f:]+\])(:[0-9]+)?$`)
var maskPath = regexp.MustCompile(`^[a-zA-Z0-9_.*:@/-]+$`)

func (f *ImageFilter) expression() (string, error) {
	if f == nil || len(f.Patterns) == 0 || (f.Mode != "mask" && f.Mode != "regex") {
		return "", fmt.Errorf("provide allowed wildcards or regular expressions")
	}
	var parts []string
	for _, pattern := range f.Patterns {
		if pattern == "" || strings.TrimSpace(pattern) != pattern {
			return "", fmt.Errorf("patterns must be nonempty and have no leading or trailing spaces")
		}
		if f.Mode == "mask" {
			host, path, ok := strings.Cut(pattern, "/")
			if !ok || !maskHost.MatchString(host) || (host != "localhost" && !strings.ContainsAny(host, ".:")) || !maskPath.MatchString(path) || strings.HasPrefix(path, "/") || strings.Contains(path, "//") {
				return "", fmt.Errorf("enter a registry and path, such as harbor.rabota.ru/*")
			}
			pattern = strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*")
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return "", fmt.Errorf("invalid regular expression: %w", err)
		}
		parts = append(parts, "("+pattern+")")
	}
	pattern := `\A(` + strings.Join(parts, "|") + `)\z`
	if _, err := regexp.Compile(pattern); err != nil {
		return "", err
	}
	return "!has(c.image) || c.image.matches(" + strconv.Quote(pattern) + ")", nil
}

func Build(s Selection) (Pair, error) {
	return build(s, nil)
}

func build(s Selection, previousMessages map[string]string) (Pair, error) {
	if len(validation.IsDNS1123Label(s.Name)) > 0 || (s.Namespace != "*" && len(validation.IsDNS1123Label(s.Namespace)) > 0) {
		return Pair{}, fmt.Errorf("check the policy name and scope")
	}
	if s.Mode != "Deny" && s.Mode != "Warn" {
		return Pair{}, fmt.Errorf("mode must be Deny or Warn")
	}
	chosen := map[string]bool{}
	for _, k := range s.Rules {
		if _, ok := catalog.Rules[k]; !ok {
			return Pair{}, fmt.Errorf("unknown rule %q", k)
		}
		chosen[k] = true
	}
	if (s.Images != nil) != chosen["onlyimage"] {
		return Pair{}, fmt.Errorf("select the Only image rule and its image allowlist together")
	}
	var validations []admission.Validation
	var cis []string
	for _, g := range catalog.Groups {
		for _, k := range g.Keys {
			c := catalog.Rules[k]
			inPack := s.CIS && c.CIS != ""
			if !chosen[k] && !inPack {
				continue
			}
			pred, msg := c.Container, c.Name
			if k == "onlyimage" {
				var err error
				pred, err = s.Images.expression()
				if err != nil {
					return Pair{}, err
				}
				msg = "Image name is outside the allowlist."
			}
			if previous, ok := previousMessages[k]; ok {
				msg = previous
			}
			expr := c.Expr
			if expr == "" {
				lists := c.Lists
				if len(lists) == 0 {
					lists = []string{"containers", "initContainers", "ephemeralContainers"}
				}
				var all []string
				for _, l := range lists {
					all = append(all, fmt.Sprintf("(!has(object.spec.%[1]s) || object.spec.%[1]s.all(c, %[2]s))", l, pred))
				}
				expr = strings.Join(all, " && ")
			}
			if c.PodGuard != "" {
				expr = "(" + c.PodGuard + ") && (" + expr + ")"
			}
			if c.Linux {
				expr = `(has(object.spec.os) && object.spec.os.name == "windows") || (` + expr + ")"
			}
			if inPack {
				msg = "CIS " + c.CIS + " · " + msg
				cis = append(cis, c.CIS)
			}
			validations = append(validations, admission.Validation{Expression: expr, Message: msg})
		}
	}
	if len(validations) == 0 {
		return Pair{}, fmt.Errorf("select at least one rule")
	}
	intent, err := json.Marshal(s)
	if err != nil {
		return Pair{}, err
	}
	annotations := map[string]string{intentKey: string(intent)}
	if len(cis) > 0 {
		annotations["wolfee-watcher.io/cis-controls"] = strings.Join(cis, ", ")
		annotations["wolfee-watcher.io/cis-benchmark"] = "1.10"
	}
	object := meta.ObjectMeta{Name: s.Name, Labels: map[string]string{managedKey: manager}}
	podWrites := admission.RuleWithOperations{
		Operations: []admission.OperationType{admission.Create, admission.Update},
		Rule: admission.Rule{
			APIGroups: []string{""}, APIVersions: []string{"v1"},
			Resources: []string{"pods", "pods/ephemeralcontainers"},
		},
	}
	policy := &admission.ValidatingAdmissionPolicy{
		TypeMeta:   meta.TypeMeta{APIVersion: apiVersion, Kind: "ValidatingAdmissionPolicy"},
		ObjectMeta: *object.DeepCopy(),
		Spec: admission.ValidatingAdmissionPolicySpec{
			FailurePolicy: ptr.To(admission.Fail),
			MatchConstraints: &admission.MatchResources{
				ResourceRules: []admission.NamedRuleWithOperations{{RuleWithOperations: podWrites}},
			},
			Validations: validations,
			AuditAnnotations: []admission.AuditAnnotation{
				{Key: alertKey, ValueExpression: strconv.Quote(strconv.FormatBool(s.Alerts))},
			},
		},
	}
	policy.Annotations = annotations
	// The built-in failure annotation has one key for the whole admission
	// request. Give each rule its own key so simultaneous failures survive.
	for i, v := range validations {
		id := "check" + strconv.Itoa(i)
		policy.Spec.Variables = append(policy.Spec.Variables, admission.Variable{Name: id, Expression: v.Expression})
		policy.Spec.Validations[i].Expression = "variables." + id
		hit, _ := json.Marshal(map[string]string{"mode": s.Mode, "message": v.Message})
		policy.Spec.AuditAnnotations = append(policy.Spec.AuditAnnotations, admission.AuditAnnotation{Key: "block-hit-" + strconv.Itoa(i), ValueExpression: "variables." + id + " ? '' : " + strconv.Quote(string(hit))})
	}
	binding := &admission.ValidatingAdmissionPolicyBinding{
		TypeMeta:   meta.TypeMeta{APIVersion: apiVersion, Kind: "ValidatingAdmissionPolicyBinding"},
		ObjectMeta: object,
		Spec: admission.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        s.Name,
			ValidationActions: []admission.ValidationAction{admission.ValidationAction(s.Mode), admission.Audit},
		},
	}
	if s.Namespace != "*" {
		selector := &meta.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": s.Namespace}}
		policy.Annotations[scopeKey] = s.Namespace
		policy.Spec.MatchConstraints.NamespaceSelector = selector
		binding.Spec.MatchResources = &admission.MatchResources{NamespaceSelector: selector.DeepCopy()}
	}
	return Pair{policy, binding}, nil
}
