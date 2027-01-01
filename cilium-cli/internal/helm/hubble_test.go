// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helm

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	"helm.sh/helm/v4/pkg/engine"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/yaml"
)

type secretProvider struct{ dynamic.Interface }

func (p secretProvider) GetClientFor(apiVersion, kind string) (dynamic.NamespaceableResourceInterface, bool, error) {
	if apiVersion != "v1" || kind != "Secret" {
		return nil, false, fmt.Errorf("unexpected lookup for %s %s", apiVersion, kind)
	}
	return p.Resource(corev1.SchemeGroupVersion.WithResource("secrets")), true, nil
}

func TestHubbleTLSHelmUpgrade(t *testing.T) {
	chart, err := loader.LoadDir("../../../install/kubernetes/cilium")
	require.NoError(t, err)

	// Feed the rendered Secrets back through Helm's lookup on upgrade.
	render := func(t *testing.T, force bool, existing ...runtime.Object) (ca, client, server *corev1.Secret) {
		t.Helper()
		release := common.ReleaseOptions{
			Name: "cilium", Namespace: "kube-system",
			IsInstall: len(existing) == 0, IsUpgrade: len(existing) > 0,
		}
		auto := map[string]any{"method": "helm"}
		if force {
			auto["forceRegenerate"] = true
		}
		values, err := util.ToRenderValues(chart, map[string]any{
			"hubble": map[string]any{
				"relay": map[string]any{"enabled": true},
				"tls":   map[string]any{"auto": auto},
			},
		}, release, nil)
		require.NoError(t, err)
		provider := secretProvider{fake.NewSimpleDynamicClient(scheme.Scheme, existing...)}
		rendered, err := engine.RenderWithClientProvider(chart, values, provider)
		require.NoError(t, err)
		secret := func(path string) *corev1.Secret {
			t.Helper()
			var s corev1.Secret
			require.NoError(t, yaml.Unmarshal([]byte(rendered["cilium/templates/"+path]), &s))
			require.NotEmpty(t, s.Name)
			return &s
		}
		return secret("cilium-ca-secret.yaml"),
			secret("hubble/tls-helm/relay-client-secret.yaml"),
			secret("hubble/tls-helm/server-secret.yaml")
	}

	ca, client, server := render(t, false)
	partialClient, partialServer := client.DeepCopy(), server.DeepCopy()
	delete(partialClient.Data, "tls.key")
	delete(partialServer.Data, "tls.crt")
	missingCA := client.DeepCopy()
	delete(missingCA.Data, "ca.crt")
	empty := server.DeepCopy()
	empty.Data = nil

	for _, tt := range []struct {
		name     string
		existing []runtime.Object
		force    bool
		reuse    bool
	}{
		{name: "same CA", existing: []runtime.Object{ca, client, server}, reuse: true},
		{name: "new CA", existing: []runtime.Object{client, server}},
		{name: "forced renewal", existing: []runtime.Object{ca, client, server}, force: true},
		{name: "incomplete pair", existing: []runtime.Object{ca, partialClient, partialServer}},
		{name: "missing CA or data", existing: []runtime.Object{ca, missingCA, empty}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			currentCA, newClient, newServer := render(t, tt.force, tt.existing...)
			if tt.force {
				require.Equal(t, ca.Data["ca.crt"], currentCA.Data["ca.crt"])
			}
			roots := x509.NewCertPool()
			require.True(t, roots.AppendCertsFromPEM(currentCA.Data["ca.crt"]))
			checkLeaf := func(old, leaf *corev1.Secret, usage x509.ExtKeyUsage) {
				t.Helper()
				require.Equal(t, currentCA.Data["ca.crt"], leaf.Data["ca.crt"], leaf.Name)
				for _, key := range []string{"tls.crt", "tls.key"} {
					require.Equal(t, tt.reuse, bytes.Equal(old.Data[key], leaf.Data[key]), "%s %s reuse", leaf.Name, key)
				}
				pair, err := tls.X509KeyPair(leaf.Data["tls.crt"], leaf.Data["tls.key"])
				require.NoError(t, err, leaf.Name)
				_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{usage}})
				require.NoError(t, err, leaf.Name)
			}
			checkLeaf(client, newClient, x509.ExtKeyUsageClientAuth)
			checkLeaf(server, newServer, x509.ExtKeyUsageServerAuth)
		})
	}
}
