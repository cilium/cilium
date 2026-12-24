package routepolicies

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

const ServicePolicyAnnotationsKey = "gateway.cilium.io/policy-service-annotations"

type serviceAnnotationProvider interface {
	ServiceAnnotationPrefixes() map[string]string
}

type serviceAnnotationOwner struct {
	kind          schema.GroupKind
	conflictValue string
}

func (r ExtensionPolicyResolvers) ValidateServiceAnnotationOwnership() error {
	_, err := r.serviceAnnotationOwners()
	return err
}

func (r ExtensionPolicyResolvers) serviceAnnotationOwners() (map[string]serviceAnnotationOwner, error) {
	owners := make(map[string]serviceAnnotationOwner)
	for _, resolver := range r.ordered() {
		provider, ok := resolver.(serviceAnnotationProvider)
		if !ok {
			continue
		}
		kind := resolver.PolicyKind()
		prefixes := provider.ServiceAnnotationPrefixes()
		for _, prefix := range slices.Sorted(maps.Keys(prefixes)) {
			conflictValue := prefixes[prefix]
			if !strings.Contains(prefix, "/") || strings.HasPrefix(ServicePolicyAnnotationsKey, prefix) ||
				len(validation.IsQualifiedName(prefix+"4294967295-tcp")) != 0 || conflictValue == "" {
				return nil, fmt.Errorf("invalid Service annotation prefix or conflict value for %s: %q", kind, prefix)
			}
			for other := range owners {
				if strings.HasPrefix(prefix, other) || strings.HasPrefix(other, prefix) {
					return nil, fmt.Errorf("overlapping Service annotation prefixes %q and %q", prefix, other)
				}
			}
			owners[prefix] = serviceAnnotationOwner{kind: kind, conflictValue: conflictValue}
		}
	}
	return owners, nil
}

func (r ExtensionPolicyResults) ReconcileServiceAnnotations(
	existing, infrastructure, desired map[string]string,
) map[string]string {
	previous := strings.Split(existing[ServicePolicyAnnotationsKey], ",")
	hasOwnedPrefix := func(key string) bool {
		return slices.ContainsFunc(r.serviceAnnotationPrefixes, func(prefix string) bool {
			return strings.HasPrefix(key, prefix)
		})
	}
	isOwned := func(key string) bool {
		return key == ServicePolicyAnnotationsKey || slices.Contains(previous, key) || hasOwnedPrefix(key)
	}
	annotations := maps.Clone(existing)
	maps.DeleteFunc(annotations, func(key, _ string) bool { return isOwned(key) })
	for key, value := range infrastructure {
		if !isOwned(key) {
			if annotations == nil {
				annotations = make(map[string]string)
			}
			annotations[key] = value
		}
	}
	var keys []string
	for _, key := range slices.Sorted(maps.Keys(desired)) {
		if !hasOwnedPrefix(key) {
			continue
		}
		if annotations == nil {
			annotations = make(map[string]string)
		}
		annotations[key] = desired[key]
		keys = append(keys, key)
	}
	if len(keys) > 0 {
		annotations[ServicePolicyAnnotationsKey] = strings.Join(keys, ",")
	}
	return annotations
}

func SetServiceAnnotationConflicts(gateway *gatewayv1.Gateway, conflicts []string) {
	const condition = "cilium.io/ServicePolicyAnnotationConflict"
	if len(conflicts) == 0 {
		meta.RemoveStatusCondition(&gateway.Status.Conditions, condition)
		return
	}
	meta.SetStatusCondition(&gateway.Status.Conditions, metav1.Condition{
		Type: condition, Status: metav1.ConditionTrue, Reason: "ConflictingValues",
		Message:            "Conflicting policy Service annotations: " + strings.Join(conflicts, ", "),
		ObservedGeneration: gateway.Generation,
	})
}
