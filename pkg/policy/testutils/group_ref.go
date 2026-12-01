// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package testutils

import (
	"errors"
	"sync"

	"k8s.io/apimachinery/pkg/runtime/schema"

	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/policy/api"
)

// Since the below test provider is used for both agent and operator, we need to
// define them as an exported symbols.

var registerTestGroupRefProviderOnce sync.Once

const (
	TestGroupRefGroup    = "dummy.example.com"
	TestGroupRefKind     = "DummyGroup"
	TestGroupRefSource   = "dummygroup"
	TestGroupRefLabelKey = TestGroupRefGroup + "/group-name"

	TestGroupRefErrorKind         = "ErrorGroup"
	TestGroupRefErrorNameWildcard = "wildcard"
)

func TestGroupRefSelector(ref api.GroupRef) api.EndpointSelector {
	return api.NewESFromLabels(labels.NewLabel(TestGroupRefLabelKey, ref.Name, TestGroupRefSource))
}

// RegisterTestGroupRefProviders registers test-only providers. It's safe to call
// this function multiple times in parallel as it is protected with sync.Once.
func RegisterTestGroupRefProviders() error {
	var retErr error
	registerTestGroupRefProviderOnce.Do(func() {
		err := api.RegisterGroupRefProvider(
			schema.GroupKind{
				Group: TestGroupRefGroup,
				Kind:  TestGroupRefKind,
			},
			TestGroupRefSelector,
		)
		if err != nil {
			retErr = errors.Join(retErr, err)
		}

		// This provider produces different error selector based on
		// the Name field. This is used for the error injection purpose.
		err = api.RegisterGroupRefProvider(
			schema.GroupKind{
				Group: TestGroupRefGroup,
				Kind:  TestGroupRefErrorKind,
			},
			func(r api.GroupRef) api.EndpointSelector {
				switch r.Name {
				case TestGroupRefErrorNameWildcard:
					return api.EndpointSelector{
						LabelSelector: &slim_metav1.LabelSelector{},
					}
				default:
					panic("unknown error name")
				}
			},
		)
		if err != nil {
			retErr = errors.Join(retErr, err)
		}
	})
	return retErr
}
