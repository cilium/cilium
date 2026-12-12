// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package testidentity

import "github.com/cilium/cilium/pkg/policy/api"

// DummyIdentityNotifier counts FQDN selector registrations and unregistrations
// per selector.
type DummyIdentityNotifier struct {
	Registered   map[api.FQDNSelector]int
	Unregistered map[api.FQDNSelector]int
}

func NewDummyIdentityNotifier() *DummyIdentityNotifier {
	return &DummyIdentityNotifier{
		Registered:   make(map[api.FQDNSelector]int),
		Unregistered: make(map[api.FQDNSelector]int),
	}
}

func (d *DummyIdentityNotifier) RegisterFQDNSelector(selector api.FQDNSelector) (ipcacheRevision uint64) {
	d.Registered[selector]++
	return
}

func (d *DummyIdentityNotifier) UnregisterFQDNSelector(selector api.FQDNSelector) (ipcacheRevision uint64) {
	d.Unregistered[selector]++
	return
}
