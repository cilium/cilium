// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package types

import (
	"testing"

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
		errstr        string
		errcontains   string
	}{
		{
			name:          "empty",
			mcsAPISvcSpec: MCSAPIServiceSpec{},
			errstr:        "cluster is unset",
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
			errcontains: "ports[0].name: Invalid",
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
			errcontains: "ports[0].protocol: Unsupported",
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
			errcontains: "ports[0].appProtocol: Invalid",
		},
		{
			name: "valid maximum port",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol}, Ports: []mcsapiv1beta1.ServicePort{{Port: 65535, Protocol: corev1.ProtocolTCP}},
			},
		},
		{
			name: "zero port",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol}, Ports: []mcsapiv1beta1.ServicePort{{Port: 0, Protocol: corev1.ProtocolTCP}},
			},
			errcontains: "ports[0].port: Invalid",
		},
		{
			name: "out of range port",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol}, Ports: []mcsapiv1beta1.ServicePort{{Port: 65536, Protocol: corev1.ProtocolTCP}},
			},
			errcontains: "ports[0].port: Invalid",
		},
		{
			name: "valid multiple named ports",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80}, {Name: "metrics", Protocol: corev1.ProtocolTCP, Port: 81}},
			},
		},
		{
			name: "unnamed port among multiple ports",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80}, {Protocol: corev1.ProtocolTCP, Port: 81}},
			},
			errcontains: "ports[1].name: Required",
		},
		{
			name: "duplicate port name",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Ports:      []mcsapiv1beta1.ServicePort{{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80}, {Name: "http", Protocol: corev1.ProtocolTCP, Port: 81}},
			},
			errcontains: "ports[1].name: Duplicate",
		},
		{
			name: "invalid service name syntax",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "not.valid",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
			},
			errcontains: "invalid service name",
		},
		{
			name: "invalid namespace syntax",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "not.valid", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
			},
			errcontains: "invalid namespace",
		},
		{
			name: "empty IP families",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
				SessionAffinity:         corev1.ServiceAffinityNone,
			},
			errstr: "ipFamilies is unset",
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
			errstr: "ipFamilies have an unknown family: invalid",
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
			errstr: "ipFamilies contain duplicate families",
		},
		{
			name: "invalid exportCreationTimestamp",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				Type:            mcsapiv1beta1.ClusterSetIP,
				SessionAffinity: corev1.ServiceAffinityNone,
			},
			errstr: "exportCreationTimestamp is unset",
		},
		{
			name: "invalid type",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				SessionAffinity:         corev1.ServiceAffinityNone,
				IPFamilies:              []corev1.IPFamily{corev1.IPv4Protocol},
			},
			errstr: "type is unknown: ",
		},
		{
			name: "invalid session affinity",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
				IPFamilies:              []corev1.IPFamily{corev1.IPv4Protocol},
			},
			errstr: "session affinity is unknown: ",
		},
		{
			name: "invalid name",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
			},
			errstr: "name is unset",
		},
		{
			name: "invalid namespace",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
				SessionAffinity:         corev1.ServiceAffinityNone,
			},
			errstr: "namespace is unset",
		},
		{
			name: "invalid cluster",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Namespace: "bar", Name: "qux",
				ExportCreationTimestamp: exportTime,
				Type:                    mcsapiv1beta1.ClusterSetIP,
				SessionAffinity:         corev1.ServiceAffinityNone,
			},
			errstr: "cluster is unset",
		},
		{
			name: "valid metadata",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
				Labels:     map[string]string{"example.com/key": "value"}, Annotations: map[string]string{"example.com/key": "value"},
			},
		},
		{
			name: "invalid label",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol}, Labels: map[string]string{"bad key": "value"},
			},
			errcontains: "invalid labels",
		},
		{
			name: "invalid annotation",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol}, Annotations: map[string]string{"bad key": "value"},
			},
			errcontains: "invalid annotations",
		},
		{
			name: "valid client IP timeout",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityClientIP,
				IPFamilies:            []corev1.IPFamily{corev1.IPv4Protocol},
				SessionAffinityConfig: &corev1.SessionAffinityConfig{ClientIP: &corev1.ClientIPConfig{TimeoutSeconds: new(int32(86400))}},
			},
		},
		{
			name: "client IP affinity without config",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityClientIP,
				IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol},
			},
			errstr: "sessionAffinityConfig is required when session affinity is ClientIP",
		},
		{
			name: "no affinity with empty config",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityNone,
				IPFamilies:            []corev1.IPFamily{corev1.IPv4Protocol},
				SessionAffinityConfig: &corev1.SessionAffinityConfig{},
			},
			errstr: "sessionAffinityConfig must not be set when session affinity is None",
		},
		{
			name: "zero client IP timeout",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityClientIP,
				IPFamilies:            []corev1.IPFamily{corev1.IPv4Protocol},
				SessionAffinityConfig: &corev1.SessionAffinityConfig{ClientIP: &corev1.ClientIPConfig{TimeoutSeconds: new(int32(0))}},
			},
			errcontains: "invalid session affinity timeout 0",
		},
		{
			name: "excessive client IP timeout",
			mcsAPISvcSpec: MCSAPIServiceSpec{
				Cluster: "foo", Namespace: "bar", Name: "qux", ExportCreationTimestamp: exportTime,
				Type: mcsapiv1beta1.ClusterSetIP, SessionAffinity: corev1.ServiceAffinityClientIP,
				IPFamilies:            []corev1.IPFamily{corev1.IPv4Protocol},
				SessionAffinityConfig: &corev1.SessionAffinityConfig{ClientIP: &corev1.ClientIPConfig{TimeoutSeconds: new(int32(86401))}},
			},
			errcontains: "invalid session affinity timeout 86401",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.mcsAPISvcSpec.validate()
			if tt.errstr != "" {
				require.EqualError(t, err, tt.errstr)
				return
			}
			if tt.errcontains != "" {
				require.ErrorContains(t, err, tt.errcontains)
				return
			}

			require.NoError(t, err)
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
