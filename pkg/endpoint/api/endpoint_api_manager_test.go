// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"fmt"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/cilium/statedb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/endpoint"
	endpointmetadata "github.com/cilium/cilium/pkg/endpoint/metadata"
	ciliumio "github.com/cilium/cilium/pkg/k8s/apis/cilium.io"
	"github.com/cilium/cilium/pkg/k8s/client/testutils"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/k8s/tables"
	"github.com/cilium/cilium/pkg/labelsfilter"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
)

func TestHandleOutdatedPodInformer(t *testing.T) {
	defer func(current time.Duration) { handleOutdatedPodInformerRetryPeriod = current }(handleOutdatedPodInformerRetryPeriod)
	handleOutdatedPodInformerRetryPeriod = 1 * time.Millisecond

	require.NoError(t, labelsfilter.ParseLabelPrefixCfg(hivetest.Logger(t), nil, nil, ""))

	notFoundErr := k8sErrors.NewNotFound(schema.GroupResource{Group: "core", Resource: "namespace"}, "bar")

	tests := []struct {
		name    string
		epUID   string
		fetcher fetcherFn
		err     func(uid string) error
		retries uint
	}{
		{
			name: "cache miss",
			fetcher: func(run uint, nsName, podName string, newPod bool) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
				return nil, nil, endpointmetadata.ErrPodNotInStore
			},
			err:     func(string) error { return endpointmetadata.ErrPodNotInStore },
			retries: 20,
		},
		{
			name: "non-Pod metadata not found",
			fetcher: func(run uint, nsName, podName string, newPod bool) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
				return nil, nil, notFoundErr
			},
			err: func(string) error { return notFoundErr },
		},
		{
			name: "uid mismatch",
			fetcher: func(run uint, nsName, podName string, newPod bool) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
				return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
					Name: podName, Namespace: nsName, UID: "other",
				}}, &endpoint.K8sMetadata{}, nil
			},
			err: func(uid string) error {
				if uid == "" {
					return nil
				}
				return endpointmetadata.ErrPodStoreOutdated
			},
			retries: 20,
		},
		{
			name: "uid mismatch, then resolved",
			fetcher: func(run uint, nsName, podName string, newPod bool) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
				uid := types.UID("uid")
				if run < 5 {
					uid = types.UID("other")
				}

				return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
					Name: podName, Namespace: nsName, UID: uid,
				}}, &endpoint.K8sMetadata{}, nil
			},
			err:     func(string) error { return nil },
			retries: 6,
		},
		{
			name: "pod found",
			fetcher: func(run uint, nsName, podName string, newPod bool) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
				return &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{
					Name: podName, Namespace: nsName, UID: "uid",
				}}, &endpoint.K8sMetadata{}, nil
			},
			err: func(string) error { return nil },
		},
	}

	for _, epUID := range []string{"", "uid"} {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s (epUID: %s)", tt.name, epUID), func(t *testing.T) {
				k8sPodFetcher := &fetcher{fn: tt.fetcher}
				apiManager := endpointAPIManager{logger: hivetest.Logger(t), endpointMetadata: k8sPodFetcher}
				ep := endpoint.Endpoint{K8sPodName: "foo", K8sNamespace: "bar", K8sUID: epUID}

				pod, meta, err := apiManager.handleOutdatedPodInformer(t.Context(), &ep)
				assert.Equal(t, tt.err(epUID), err)
				if tt.err(epUID) == nil {
					assert.NotNil(t, pod)
					assert.NotNil(t, meta)
				}

				retries := uint(1)
				if tt.retries > 0 && epUID != "" {
					retries = tt.retries
				}
				assert.Equal(t, retries, k8sPodFetcher.runs, "Incorrect number of retries")
			})
		}
	}
}

func TestFetchMetadataForEndpointCreation(t *testing.T) {
	defer func(current time.Duration) { handleOutdatedPodInformerRetryPeriod = current }(handleOutdatedPodInformerRetryPeriod)
	handleOutdatedPodInformerRetryPeriod = time.Millisecond

	logger := hivetest.Logger(t)
	require.NoError(t, labelsfilter.ParseLabelPrefixCfg(logger, nil, nil, ""))
	for _, tt := range []struct {
		name         string
		apiUID       types.UID
		mirror       bool
		staleUID     bool
		cacheCatchUp bool
		wantErr      string
	}{
		{name: "persistent cache miss", apiUID: "uid"},
		{name: "previous Pod in cache", apiUID: "uid", staleUID: true},
		{name: "cache catches up before refresh", apiUID: "uid", cacheCatchUp: true},
		{name: "mismatched API UID", apiUID: "other", wantErr: "does not match CNI Pod UID"},
		{name: "mirror Pod", apiUID: "mirror", mirror: true},
		{name: "API lookup fails", wantErr: `pods "foo" not found`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db := statedb.New()
			pods, err := tables.NewPodTable(db)
			require.NoError(t, err)
			namespaces, err := tables.NewNamespaceTable(db)
			require.NoError(t, err)
			txn := db.WriteTxn(namespaces)
			_, _, err = namespaces.Insert(txn, tables.Namespace{Name: "bar"})
			require.NoError(t, err)
			txn.Commit()

			fake, cs := testutils.NewFakeClientset(logger)
			apiPod := &slim_corev1.Pod{
				ObjectMeta: slim_metav1.ObjectMeta{
					Name: "foo", Namespace: "bar", UID: tt.apiUID, Labels: map[string]string{"app": "api"},
				},
				Spec: slim_corev1.PodSpec{Containers: []slim_corev1.Container{{
					Ports: []slim_corev1.ContainerPort{{Name: "http", Protocol: slim_corev1.ProtocolTCP, ContainerPort: 8080}},
				}}},
			}
			if tt.mirror {
				apiPod.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: "uid"}
			}
			if tt.apiUID != "" {
				_, err := cs.Slim().CoreV1().Pods("bar").Create(t.Context(), apiPod, metav1.CreateOptions{})
				require.NoError(t, err)
			}
			fake.SlimFakeClientset.ClearActions()

			insertCachedPod := func(pod *slim_corev1.Pod) {
				txn := db.WriteTxn(pods)
				_, _, err := pods.Insert(txn, tables.LocalPod{Pod: pod})
				require.NoError(t, err)
				txn.Commit()
			}
			if tt.staleUID {
				oldPod := apiPod.DeepCopy()
				oldPod.UID = "previous"
				oldPod.Labels["app"] = "previous"
				insertCachedPod(oldPod)
			}

			manager := endpointAPIManager{
				logger: logger, clientset: cs,
				endpointMetadata: endpointmetadata.NewEndpointMetadataFetcher(logger, &option.DaemonConfig{}, cmtypes.ClusterInfo{}, db, pods, namespaces),
			}
			ep := &endpoint.Endpoint{K8sPodName: "foo", K8sNamespace: "bar", K8sUID: "uid"}
			pod, metadata, refresh, err := manager.fetchMetadataForEndpointCreation(t.Context(), ep)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, pod)
				assert.Nil(t, metadata)
				pod, metadata, err = refresh("bar", "foo", "uid", true)
				require.ErrorIs(t, err, endpointmetadata.ErrPodNotInStore)
				assert.Nil(t, pod)
				assert.Nil(t, metadata)
			} else {
				require.NoError(t, err)
				require.Equal(t, tt.apiUID, pod.UID)
				require.Equal(t, "api", metadata.IdentityLabels["app"].Value)

				cachedPod := apiPod.DeepCopy()
				cachedPod.Labels["app"] = "cache"
				if !tt.cacheCatchUp {
					_, metadata, err = refresh("bar", "foo", "uid", true)
					require.ErrorIs(t, err, endpoint.ErrMetadataPendingCache)
					require.Equal(t, "api", metadata.IdentityLabels["app"].Value)
					assert.Contains(t, metadata.IdentityLabels, ciliumio.NamedPortsIdentityLabelNameForIndex(0))

					pod, metadata, err = refresh("bar", "foo", "uid", true)
					require.ErrorIs(t, err, endpoint.ErrMetadataPendingCache)
					assert.Nil(t, pod)
					assert.Nil(t, metadata)
				}
				insertCachedPod(cachedPod)
				_, metadata, err = refresh("bar", "foo", "uid", true)
				require.NoError(t, err)
				require.Equal(t, "cache", metadata.IdentityLabels["app"].Value)
				assert.Contains(t, metadata.IdentityLabels, ciliumio.NamedPortsIdentityLabelNameForIndex(0))
			}
			actions := fake.SlimFakeClientset.Actions()
			require.Len(t, actions, 1)
			assert.True(t, actions[0].Matches("get", "pods"))
		})
	}
}

type fetcherFn func(run uint, nsName, podName string, newPod bool) (*slim_corev1.Pod, *endpoint.K8sMetadata, error)

type fetcher struct {
	fn   fetcherFn
	runs uint
}

// FetchK8sMetadataForEndpoint implements metadata.EndpointMetadataFetcher.
func (f *fetcher) FetchK8sMetadataForEndpoint(nsName string, podName string, uid string, newPod bool) (*slim_corev1.Pod, *endpoint.K8sMetadata, error) {
	defer func() { f.runs++ }()

	pod, m, err := f.fn(f.runs, nsName, podName, newPod)
	if uid != "" && err == nil && pod != nil && string(pod.GetUID()) != uid {
		return nil, nil, endpointmetadata.ErrPodStoreOutdated
	}
	return pod, m, err
}

// FetchK8sMetadataForEndpointFromPod implements metadata.EndpointMetadataFetcher.
func (f *fetcher) FetchK8sMetadataForEndpointFromPod(p *slim_corev1.Pod, newPod bool) (*endpoint.K8sMetadata, error) {
	_, m, err := f.FetchK8sMetadataForEndpoint(p.Namespace, p.Name, string(p.UID), newPod)
	return m, err
}

var _ endpointmetadata.EndpointMetadataFetcher = &fetcher{}
