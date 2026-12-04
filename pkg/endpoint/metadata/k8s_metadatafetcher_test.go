// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package metadata

import (
	"testing"

	"github.com/cilium/statedb"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/k8s/tables"
)

func TestPodCacheMissIsNotFound(t *testing.T) {
	db := statedb.New()
	pods, err := tables.NewPodTable(db)
	require.NoError(t, err)
	fetcher := cachedEndpointMetadataFetcher{db: db, pods: pods}
	_, _, err = fetcher.FetchK8sMetadataForEndpoint("bar", "foo", "uid", false)
	require.ErrorIs(t, err, ErrPodNotInStore)
	require.True(t, k8sErrors.IsNotFound(err))
}

func TestPodUIDMatches(t *testing.T) {
	storeUID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	otherUID := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

	tests := []struct {
		name string
		uid  string
		pod  *slim_corev1.Pod
		want bool
	}{
		{
			name: "empty UID is exempt",
			uid:  "",
			pod:  &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{UID: types.UID(storeUID)}},
			want: true,
		},
		{
			name: "matching UID",
			uid:  storeUID,
			pod:  &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{UID: types.UID(storeUID)}},
			want: true,
		},
		{
			name: "mismatched UID",
			uid:  otherUID,
			pod: &slim_corev1.Pod{
				ObjectMeta: slim_metav1.ObjectMeta{
					UID: types.UID(storeUID),
				},
			},
			want: false,
		},
		{
			name: "mirror Pod is exempt",
			uid:  otherUID,
			pod: &slim_corev1.Pod{
				ObjectMeta: slim_metav1.ObjectMeta{
					UID: types.UID(storeUID),
					Annotations: map[string]string{
						corev1.MirrorPodAnnotationKey: otherUID,
					},
				},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := PodUIDMatches(tt.uid, tt.pod)
			require.Equal(t, tt.want, got)
		})
	}
}
