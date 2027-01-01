package routepolicies

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

type TargetScope int

const (
	GatewayTarget TargetScope = iota
	RouteTarget
	RuleTarget
)

type Attachment struct {
	Policy client.Object
	Scope  TargetScope
}

type Attachments[K comparable] map[K]Attachment

func (a Attachments[K]) Add(policy client.Object, targets map[K]TargetScope) {
	for key, scope := range targets {
		current, exists := a[key]
		if !exists || scope > current.Scope || (scope == current.Scope && olderPolicy(policy, current.Policy)) {
			a[key] = Attachment{Policy: policy, Scope: scope}
		}
	}
}

func olderPolicy(a, b client.Object) bool {
	return cmp.Or(
		a.GetCreationTimestamp().Time.Compare(b.GetCreationTimestamp().Time),
		cmp.Compare(a.GetNamespace(), b.GetNamespace()),
		cmp.Compare(a.GetName(), b.GetName()),
	) < 0
}

func (a Attachments[K]) Outcome(policy client.Object, targets map[K]TargetScope) ([]K, metav1.Condition) {
	condition := metav1.Condition{
		Type:               string(gatewayv1.PolicyConditionAccepted),
		Status:             metav1.ConditionTrue,
		Reason:             string(gatewayv1.PolicyReasonAccepted),
		Message:            "Policy accepted",
		ObservedGeneration: policy.GetGeneration(),
	}
	var winners []K
	var conflicts []string
	for key := range targets {
		winner := a[key].Policy
		if winner == policy {
			winners = append(winners, key)
		} else {
			conflicts = append(conflicts, client.ObjectKeyFromObject(winner).String())
		}
	}
	if len(conflicts) != 0 {
		slices.Sort(conflicts)
		condition.Status = metav1.ConditionFalse
		condition.Reason = string(gatewayv1.PolicyReasonConflicted)
		condition.Message = fmt.Sprintf("Policy applies to %d of %d attachments. Conflicting winners: %s",
			len(winners), len(targets), strings.Join(slices.Compact(conflicts), ", "))
	}
	return winners, condition
}

func (input Input) MatchesGatewayTarget(namespace, name string) bool {
	return namespace == input.Gateway.Namespace && (name == "" || name == input.Gateway.Name)
}
