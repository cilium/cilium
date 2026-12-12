// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package clustermesh

import (
	"context"
	"fmt"
	"slices"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/cache"

	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/kvstore/store"
	"github.com/cilium/cilium/pkg/lock"
)

// fakeStore is a minimal resource.Store backed by a map, implementing only
// the methods leveraged by the synchronizers. The namespace index is always
// supported, while additional indexes can be configured through indexers.
type fakeStore[T runtime.Object] struct {
	resource.Store[T]

	mu       lock.Mutex
	objects  map[resource.Key]T
	indexers map[string]func(T) []string
}

func newFakeStore[T runtime.Object](indexers map[string]func(T) []string) *fakeStore[T] {
	return &fakeStore[T]{
		objects:  make(map[resource.Key]T),
		indexers: indexers,
	}
}

func (f *fakeStore[T]) add(obj T) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[resource.NewKey(obj)] = obj
}

func (f *fakeStore[T]) remove(obj T) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.objects, resource.NewKey(obj))
}

func (f *fakeStore[T]) GetByKey(key resource.Key) (T, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj, ok := f.objects[key]
	return obj, ok, nil
}

func (f *fakeStore[T]) ByIndex(indexName, indexedValue string) ([]T, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	indexer, ok := f.indexers[indexName]
	if !ok && indexName != cache.NamespaceIndex {
		return nil, fmt.Errorf("index %q not found", indexName)
	}

	var out []T
	for key, obj := range f.objects {
		switch {
		case indexName == cache.NamespaceIndex:
			if key.Namespace == indexedValue {
				out = append(out, obj)
			}
		case slices.Contains(indexer(obj), indexedValue):
			out = append(out, obj)
		}
	}
	return out, nil
}

// fakeResource is a resource.Resource whose events are emitted by the test,
// independently of the content of the store, to model the subscriber lag.
type fakeResource[T runtime.Object] struct {
	resource.Resource[T]

	store  *fakeStore[T]
	events chan resource.Event[T]
}

func newFakeResource[T runtime.Object](indexers map[string]func(T) []string) *fakeResource[T] {
	return &fakeResource[T]{store: newFakeStore(indexers), events: make(chan resource.Event[T])}
}

func (f *fakeResource[T]) Events(context.Context, ...resource.EventsOpt) <-chan resource.Event[T] {
	return f.events
}

func (f *fakeResource[T]) Store(context.Context) (resource.Store[T], error) {
	return f.store, nil
}

// emit sends an event for the given object, and waits for it to be processed.
func (f *fakeResource[T]) emit(kind resource.EventKind, obj T) {
	done := make(chan struct{})
	event := resource.Event[T]{Kind: kind, Object: obj, Done: func(error) { close(done) }}
	if kind != resource.Sync {
		event.Key = resource.NewKey(obj)
	}
	f.events <- event
	<-done
}

// fakeSyncStore records the current content of the kvstore, as resulting from
// the upsert and delete operations issued by the synchronizers.
type fakeSyncStore struct {
	store.SyncStore

	kvs    map[string]string
	synced bool
}

func newFakeSyncStore() *fakeSyncStore {
	return &fakeSyncStore{kvs: make(map[string]string)}
}

func (f *fakeSyncStore) UpsertKey(_ context.Context, key store.Key) error {
	value, err := key.Marshal()
	if err != nil {
		return err
	}
	f.kvs[key.GetKeyName()] = string(value)
	return nil
}

func (f *fakeSyncStore) DeleteKey(_ context.Context, key store.NamedKey) error {
	delete(f.kvs, key.GetKeyName())
	return nil
}

func (f *fakeSyncStore) Synced(context.Context, ...func(context.Context)) error {
	f.synced = true
	return nil
}

// fakeNamespaceManager treats all namespaces as global. Namespace transitions
// are covered by the globalnamespace*.txtar script tests.
type fakeNamespaceManager struct {
	err error
}

func (f *fakeNamespaceManager) IsGlobalNamespaceByName(string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return true, nil
}

func (f *fakeNamespaceManager) IsGlobalNamespaceByObject(*slim_corev1.Namespace) bool {
	return true
}

func nsEvent(kind resource.EventKind, name string) resource.Event[*slim_corev1.Namespace] {
	ns := &slim_corev1.Namespace{ObjectMeta: slim_metav1.ObjectMeta{Name: name}}
	return resource.Event[*slim_corev1.Namespace]{
		Kind: kind, Key: resource.NewKey(ns), Object: ns, Done: func(error) {},
	}
}
