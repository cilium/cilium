// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package testutils

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/discovery"
	fakediscovery "k8s.io/client-go/discovery/fake"
	k8sTesting "k8s.io/client-go/testing"
	policy_clientset "sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned"
	policy_scheme "sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned/scheme"
	policyv1alpha1 "sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned/typed/apis/v1alpha1"
	fakepolicyv1alpha1 "sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned/typed/apis/v1alpha1/fake"
	policyv1alpha2 "sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned/typed/apis/v1alpha2"
	fakepolicyv1alpha2 "sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned/typed/apis/v1alpha2/fake"
	policyv1beta1 "sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned/typed/apis/v1beta1"
	fakepolicyv1beta1 "sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned/typed/apis/v1beta1/fake"
)

// PolicyFakeClientset is a local copy of the fake clientset generated in
// sigs.k8s.io/network-policy-api/pkg/client/clientset/versioned/fake.
//
// The upstream fake package does not compile against k8s.io/* v0.38, because
// its applyconfiguration package is still generated against
// structured-merge-diff/v6. The typed fakes it is built from still compile.
// Drop this file and use the upstream fake again once network-policy-api is
// regenerated for k8s.io/* v0.38.
type PolicyFakeClientset struct {
	k8sTesting.Fake
	discovery *fakediscovery.FakeDiscovery
	tracker   k8sTesting.ObjectTracker
}

var (
	_ policy_clientset.Interface = &PolicyFakeClientset{}
	_ k8sTesting.FakeClient      = &PolicyFakeClientset{}
)

// newPolicyFakeClientset mirrors the upstream fake's NewSimpleClientset.
func newPolicyFakeClientset(objects ...runtime.Object) *PolicyFakeClientset {
	o := k8sTesting.NewObjectTracker(policy_scheme.Scheme, policy_scheme.Codecs.UniversalDecoder())
	for _, obj := range objects {
		if err := o.Add(obj); err != nil {
			panic(err)
		}
	}

	cs := &PolicyFakeClientset{tracker: o}
	cs.discovery = &fakediscovery.FakeDiscovery{Fake: &cs.Fake}
	cs.AddReactor("*", "*", k8sTesting.ObjectReaction(o))
	cs.AddWatchReactor("*", func(action k8sTesting.Action) (handled bool, ret watch.Interface, err error) {
		var opts metav1.ListOptions
		if watchAction, ok := action.(k8sTesting.WatchActionImpl); ok {
			opts = watchAction.ListOptions
		}
		w, err := o.Watch(action.GetResource(), action.GetNamespace(), opts)
		if err != nil {
			return false, nil, err
		}
		return true, w, nil
	})

	return cs
}

func (c *PolicyFakeClientset) Discovery() discovery.DiscoveryInterface {
	return c.discovery
}

func (c *PolicyFakeClientset) Tracker() k8sTesting.ObjectTracker {
	return c.tracker
}

func (c *PolicyFakeClientset) IsWatchListSemanticsUnSupported() bool {
	return true
}

func (c *PolicyFakeClientset) PolicyV1alpha1() policyv1alpha1.PolicyV1alpha1Interface {
	return &fakepolicyv1alpha1.FakePolicyV1alpha1{Fake: &c.Fake}
}

func (c *PolicyFakeClientset) PolicyV1alpha2() policyv1alpha2.PolicyV1alpha2Interface {
	return &fakepolicyv1alpha2.FakePolicyV1alpha2{Fake: &c.Fake}
}

func (c *PolicyFakeClientset) PolicyV1beta1() policyv1beta1.PolicyV1beta1Interface {
	return &fakepolicyv1beta1.FakePolicyV1beta1{Fake: &c.Fake}
}
