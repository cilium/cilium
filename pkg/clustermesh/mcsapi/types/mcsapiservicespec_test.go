// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package types

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	mcsapiv1beta1 "sigs.k8s.io/mcs-api/pkg/apis/v1beta1"
)

func TestMCSAPIServiceSpec(t *testing.T) {
	exportTime := metav1.Now().Rfc3339Copy()
	// We need to do this as unmarshal from json also does this and we do not
	// call the Equal method from the time struct which handle time zone difference
	exportTime.Time = exportTime.Local()

	mcsAPISvcSpec := MCSAPIServiceSpec{
		Cluster:                 "cluster1",
		Name:                    "foo",
		Namespace:               "bar",
		ExportCreationTimestamp: exportTime,
		Ports:                   []mcsapiv1beta1.ServicePort{},
		Type:                    mcsapiv1beta1.ClusterSetIP,
		SessionAffinity:         corev1.ServiceAffinityNone,
		IPFamilies:              []corev1.IPFamily{corev1.IPv4Protocol},
	}
	require.Equal(t, "cluster1/bar/foo", mcsAPISvcSpec.GetKeyName())

	b, err := mcsAPISvcSpec.Marshal()
	require.NoError(t, err)

	unmarshal := MCSAPIServiceSpec{}
	err = unmarshal.Unmarshal("", b)
	require.NoError(t, err)
	require.Equal(t, unmarshal, mcsAPISvcSpec)
}

func TestMCSAPIServiceSpecValidate(t *testing.T) {
	exportTime := metav1.Now().Rfc3339Copy()
	// We need to do this as unmarshal from json also does this and we do not
	// call the Equal method from the time struct which handle time zone difference
	exportTime.Time = exportTime.Local()

	tests := []struct {
		name          string
		mcsAPISvcSpec MCSAPIServiceSpec
		assert        assert.ErrorAssertionFunc
	}{
		{
			name:          "empty",
			mcsAPISvcSpec: MCSAPIServiceSpec{},
			assert:        assert.Error,
		},
		{
			name: "minimum information",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
				SessionAffinity:         corev1.ServiceAffinityNone,
				IPFamilies:              []corev1.IPFamily{corev1.IPv4Protocol},
			},
			assert: assert.NoError,
		},
		{
			name: "valid TCP port",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Port: 80, Protocol: corev1.ProtocolTCP, AppProtocol: new("kubernetes.io/h2c")}},
			},
			assert: assert.NoError,
		},
		{
			name: "valid named UDP port",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Name: "http-udp", Protocol: corev1.ProtocolUDP, Port: 80}},
			},
			assert: assert.NoError,
		},
		{
			name: "invalid port name",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Name: "not.valid", Protocol: corev1.ProtocolTCP, Port: 80}},
			},
			assert: assert.Error,
		},
		{
			name: "invalid port protocol",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Name: "http", Protocol: corev1.Protocol("ICMP"), Port: 80}},
			},
			assert: assert.Error,
		},
		{
			name: "invalid app protocol",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Port: 80, Protocol: corev1.ProtocolTCP, AppProtocol: new("bad protocol")}},
			},
			assert: assert.Error,
		},
		{
			name: "valid maximum port",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol}, Ports: []mcsapiv1beta1.ServicePort{{Port: 65535, Protocol: corev1.ProtocolTCP}},
			},
			assert: assert.NoError,
		},
		{
			name: "zero port",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol}, Ports: []mcsapiv1beta1.ServicePort{{Port: 0, Protocol: corev1.ProtocolTCP}},
			},
			assert: assert.Error,
		},
		{
			name: "out of range port",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol}, Ports: []mcsapiv1beta1.ServicePort{{Port: 65536, Protocol: corev1.ProtocolTCP}},
			},
			assert: assert.Error,
		},
		{
			name: "valid multiple named ports",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80}, {Name: "metrics", Protocol: corev1.ProtocolTCP, Port: 81}},
			},
			assert: assert.NoError,
		},
		{
			name: "unnamed port among multiple ports",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80}, {Protocol: corev1.ProtocolTCP, Port: 81}},
			},
			assert: assert.Error,
		},
		{
			name: "duplicate port name",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80}, {Name: "http", Protocol: corev1.ProtocolTCP, Port: 81}},
			},
			assert: assert.Error,
		},
		{
			name: "invalid service name syntax",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "not.valid",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
			},
			assert: assert.Error,
		},
		{
			name: "invalid namespace syntax",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "not.valid", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
			},
			assert: assert.Error,
		},
		{
			name: "empty IP families",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
				SessionAffinity:         corev1.ServiceAffinityNone,
			},
			assert: assert.Error,
		},
		{
			name: "unknown IP family",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
				SessionAffinity:         corev1.ServiceAffinityNone,
				IPFamilies:              []corev1.IPFamily{"invalid"},
			},
			assert: assert.Error,
		},
		{
			name: "duplicated IP family",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
				SessionAffinity:         corev1.ServiceAffinityNone,
				IPFamilies:              []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv4Protocol},
			},
			assert: assert.Error,
		},
		{
			name: "invalid exportCreationTimestamp",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				Type:            mcsapiv1beta1.ClusterSetIP,
				SessionAffinity: corev1.ServiceAffinityNone,
			},
			assert: assert.Error,
		},
		{
			name: "invalid type",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				SessionAffinity:         corev1.ServiceAffinityNone,
			},
			assert: assert.Error,
		},
		{
			name: "invalid session affinity",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
			},
			assert: assert.Error,
		},
		{
			name: "invalid name",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
			},
			assert: assert.Error,
		},
		{
			name: "invalid namespace",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
				SessionAffinity:         corev1.ServiceAffinityNone,
			},
			assert: assert.Error,
		},
		{
			name: "invalid cluster",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
				SessionAffinity:         corev1.ServiceAffinityNone,
			},
			assert: assert.Error,
		},
		{
			name: "valid metadata",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Labels:     map[string]string{"example.com/key": "value"}, Annotations: map[string]string{"example.com/key": "value"},
			},
			assert: assert.NoError,
		},
		{
			name: "invalid label",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol}, Labels: map[string]string{"bad key": "value"},
			},
			assert: assert.Error,
		},
		{
			name: "invalid annotation",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol}, Annotations: map[string]string{"bad key": "value"},
			},
			assert: assert.Error,
		},
		{
			name: "valid client IP timeout",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityClientIP,
				IPFamilies:            []corev1.IPFamily{corev1.IPv4Protocol},
				SessionAffinityConfig: &corev1.SessionAffinityConfig{ClientIP: &corev1.ClientIPConfig{TimeoutSeconds: new(int32(86400))}},
			},
			assert: assert.NoError,
		},
		{
			name: "client IP affinity without config",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityClientIP,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
			},
			assert: assert.Error,
		},
		{
			name: "no affinity with empty config",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies:            []corev1.IPFamily{corev1.IPv4Protocol},
				SessionAffinityConfig: &corev1.SessionAffinityConfig{},
			},
			assert: assert.Error,
		},
		{
			name: "zero client IP timeout",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityClientIP,
				IPFamilies:            []corev1.IPFamily{corev1.IPv4Protocol},
				SessionAffinityConfig: &corev1.SessionAffinityConfig{ClientIP: &corev1.ClientIPConfig{TimeoutSeconds: new(int32(0))}},
			},
			assert: assert.Error,
		},
		{
			name: "excessive client IP timeout",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityClientIP,
				IPFamilies:            []corev1.IPFamily{corev1.IPv4Protocol},
				SessionAffinityConfig: &corev1.SessionAffinityConfig{ClientIP: &corev1.ClientIPConfig{TimeoutSeconds: new(int32(86401))}},
			},
			assert: assert.Error,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.assert(t, tt.mcsAPISvcSpec.validate())
		})
	}
}

func TestValidatingClusterService(t *testing.T) {
	exportTime := metav1.Now().Rfc3339Copy()
	// We need to do this as unmarshal from json also does this and we do not
	// call the Equal method from the time struct which handle time zone difference
	exportTime.Time = exportTime.Local()

	mcsAPISvcSpec := MCSAPIServiceSpec{
		Cluster: "foo", Namespace: "bar", Name: "qux",
		ExportCreationTimestamp: exportTime,
		Type:                    mcsapiv1beta1.ClusterSetIP,
		SessionAffinity:         corev1.ServiceAffinityNone,
		IPFamilies:              []corev1.IPFamily{corev1.IPv4Protocol},
	}
	data, err := mcsAPISvcSpec.Marshal()
	require.NoError(t, err)

	tests := []struct {
		name      string
		key       string
		validator mcsAPIServiceSpecValidator
		errstr    string
	}{
		{
			name:      "valid cluster name",
			validator: ClusterNameValidator("foo"),
		},
		{
			name:      "invalid cluster name",
			validator: ClusterNameValidator("fred"),
			errstr:    "unexpected cluster name: got foo, expected fred",
		},
		{
			name:      "valid namespaced name",
			key:       "bar/qux",
			validator: NamespacedNameValidator(),
		},
		{
			name:      "invalid namespaced name",
			key:       "fred/qux",
			validator: NamespacedNameValidator(),
			errstr:    "namespaced name does not match key: got bar/qux, expected fred/qux",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := KeyCreator(tt.validator)()
			err = got.Unmarshal(tt.key, data)
			if tt.errstr != "" {
				require.EqualError(t, err, tt.errstr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, mcsAPISvcSpec, got.(*ValidatingMCSAPIServiceSpec).MCSAPIServiceSpec)
		})
	}
}
