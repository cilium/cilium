// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sTesting "k8s.io/client-go/testing"

	operatorOption "github.com/cilium/cilium/operator/option"
	k8sClientTestUtils "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/option"
)

func TestIsCRDNotFound(t *testing.T) {
	notFoundGWClass := k8serrors.NewNotFound(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "gatewayclasses"}, "cilium")
	notFoundGateway := k8serrors.NewNotFound(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "gateways"}, "cilium")
	versionNotFound := fmt.Errorf("%w: %s %s", errCRDVersionNotFound, "gatewayclasses.gateway.networking.k8s.io", "v1")
	internalErr := k8serrors.NewInternalError(errors.New("etcdserver: leader changed"))

	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "nil error",
			err:      nil,
			expected: false,
		},
		{
			name:     "not found",
			err:      notFoundGWClass,
			expected: true,
		},
		{
			name:     "CRD version not found",
			err:      versionNotFound,
			expected: true,
		},
		{
			name:     "joined not found and version not found",
			err:      errors.Join(notFoundGWClass, notFoundGateway, versionNotFound),
			expected: true,
		},
		{
			name:     "joined EOF and not found",
			err:      errors.Join(io.EOF, notFoundGWClass),
			expected: true,
		},
		{
			name:     "joined internal server error and version not found",
			err:      errors.Join(internalErr, versionNotFound),
			expected: true,
		},
		{
			name:     "joined retryable errors",
			err:      errors.Join(internalErr, io.EOF),
			expected: false,
		},
		{
			name:     "internal error (500)",
			err:      internalErr,
			expected: false,
		},
		{
			name: "unexpected server error (500)",
			err: &k8serrors.StatusError{
				ErrStatus: metav1.Status{
					Code:   500,
					Reason: metav1.StatusReasonUnknown,
				},
			},
			expected: false,
		},
		{
			name:     "service unavailable (503)",
			err:      k8serrors.NewServiceUnavailable("API server is shutting down"),
			expected: false,
		},
		{
			name:     "server timeout (504)",
			err:      k8serrors.NewServerTimeout(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "gatewayclasses"}, "get", 5),
			expected: false,
		},
		{
			name:     "too many requests (429)",
			err:      k8serrors.NewTooManyRequests("rate limited", 5),
			expected: false,
		},
		{
			name:     "unauthorized (401)",
			err:      k8serrors.NewUnauthorized("Unauthorized"),
			expected: false,
		},
		{
			name:     "forbidden (403)",
			err:      k8serrors.NewForbidden(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, "gatewayclasses.gateway.networking.k8s.io", errors.New("RBAC syncing")),
			expected: false,
		},
		{
			name:     "EOF from restarting apiserver proxy",
			err:      io.EOF,
			expected: false,
		},
		{
			name:     "connection refused",
			err:      syscall.ECONNREFUSED,
			expected: false,
		},
		{
			name:     "connection reset",
			err:      syscall.ECONNRESET,
			expected: false,
		},
		{
			name:     "timed out errno",
			err:      syscall.ETIMEDOUT,
			expected: false,
		},
		{
			name:     "generic unrecognized error",
			err:      errors.New("some unexpected error"),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, isCRDNotFound(tt.err), "isCRDNotFound(%v) should return %v", tt.err, tt.expected)
		})
	}
}

func makeGatewayCRD(gvk schema.GroupVersionKind) *apiextensionsv1.CustomResourceDefinition {
	return &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name: gvk.GroupKind().String(),
		},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{
				{Name: gvk.Version, Served: true, Storage: true},
			},
		},
	}
}

func installCRDs(t *testing.T, fcs *k8sClientTestUtils.FakeClientset, gvks ...schema.GroupVersionKind) {
	t.Helper()
	crds := make(map[string]*apiextensionsv1.CustomResourceDefinition, len(gvks))
	for _, gvk := range gvks {
		crd := makeGatewayCRD(gvk)
		crds[crd.Name] = crd
	}

	fcs.APIExtFakeClientset.PrependReactor("get", "customresourcedefinitions",
		func(action k8sTesting.Action) (bool, runtime.Object, error) {
			getAction, ok := action.(k8sTesting.GetAction)
			require.True(t, ok)

			crd, found := crds[getAction.GetName()]
			if !found {
				return false, nil, nil
			}

			return true, crd.DeepCopy(), nil
		},
	)
}

func TestCheckCRDs(t *testing.T) {
	t.Run("required CRDs present and optional CRDs missing", func(t *testing.T) {
		logger := hivetest.Logger(t)
		fcs, cs := k8sClientTestUtils.NewFakeClientset(logger)
		installCRDs(t, fcs, requiredGVKs...)

		present, err := checkCRDs(t.Context(), cs, logger, requiredGVKs, optionalGVKs)
		require.NoError(t, err)
		assert.Empty(t, present)
	})

	t.Run("optional CRDs present, missing, and wrong version", func(t *testing.T) {
		logger := hivetest.Logger(t)
		fcs, cs := k8sClientTestUtils.NewFakeClientset(logger)
		require.GreaterOrEqual(t, len(optionalGVKs), 2)

		presentOpt := optionalGVKs[0]
		wrongVersionOpt := schema.GroupVersionKind{
			Group:   optionalGVKs[1].Group,
			Version: "v0unsupported",
			Kind:    optionalGVKs[1].Kind,
		}
		gvks := append([]schema.GroupVersionKind{}, requiredGVKs...)
		gvks = append(gvks, presentOpt, wrongVersionOpt)
		installCRDs(t, fcs, gvks...)

		present, err := checkCRDs(t.Context(), cs, logger, requiredGVKs, optionalGVKs)
		require.NoError(t, err)
		assert.Equal(t, []schema.GroupVersionKind{presentOpt}, present)
	})

	t.Run("required CRD missing returns NotFound error", func(t *testing.T) {
		logger := hivetest.Logger(t)
		_, cs := k8sClientTestUtils.NewFakeClientset(logger)

		_, err := checkCRDs(t.Context(), cs, logger, requiredGVKs, optionalGVKs)
		require.Error(t, err)
		assert.True(t, isCRDNotFound(err))
	})

	t.Run("required CRD wrong version returns errCRDVersionNotFound", func(t *testing.T) {
		logger := hivetest.Logger(t)
		fcs, cs := k8sClientTestUtils.NewFakeClientset(logger)

		wrongVersionReq := schema.GroupVersionKind{
			Group:   requiredGVKs[0].Group,
			Version: "v0unsupported",
			Kind:    requiredGVKs[0].Kind,
		}
		gvks := append([]schema.GroupVersionKind{wrongVersionReq}, requiredGVKs[1:]...)
		installCRDs(t, fcs, gvks...)

		_, err := checkCRDs(t.Context(), cs, logger, requiredGVKs, optionalGVKs)
		require.ErrorIs(t, err, errCRDVersionNotFound)
		assert.True(t, isCRDNotFound(err))
	})

	t.Run("non-NotFound error on optional CRD is returned rather than ignored", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{
				name: "internal server error (500)",
				err:  k8serrors.NewInternalError(errors.New("etcdserver: leader changed")),
			},
			{
				name: "forbidden (403)",
				err:  k8serrors.NewForbidden(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, optionalGVKs[0].GroupKind().String(), errors.New("RBAC syncing")),
			},
			{
				name: "EOF",
				err:  io.EOF,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				logger := hivetest.Logger(t)
				fcs, cs := k8sClientTestUtils.NewFakeClientset(logger)
				installCRDs(t, fcs, requiredGVKs...)

				fcs.APIExtFakeClientset.PrependReactor("get", "customresourcedefinitions",
					func(action k8sTesting.Action) (bool, runtime.Object, error) {
						getAction, ok := action.(k8sTesting.GetAction)
						require.True(t, ok)
						if getAction.GetName() == optionalGVKs[0].GroupKind().String() {
							return true, nil, tc.err
						}
						return false, nil, nil
					},
				)

				_, err := checkCRDs(t.Context(), cs, logger, requiredGVKs, optionalGVKs)
				require.ErrorIs(t, err, tc.err)
				assert.False(t, isCRDNotFound(err))
			})
		}
	})
}

func withEnableGatewayAPI(t *testing.T, enabled bool) {
	t.Helper()
	prev := operatorOption.Config.EnableGatewayAPI
	operatorOption.Config.EnableGatewayAPI = enabled
	t.Cleanup(func() {
		operatorOption.Config.EnableGatewayAPI = prev
	})
}

func TestInitGatewayAPIController_CRDErrors(t *testing.T) {
	newParams := func(t *testing.T, kpr string, enableNodePort bool) (*k8sClientTestUtils.FakeClientset, gatewayAPIParams) {
		t.Helper()
		logger := hivetest.Logger(t)
		fcs, cs := k8sClientTestUtils.NewFakeClientset(logger)
		return fcs, gatewayAPIParams{
			Logger:    logger,
			K8sClient: cs,
			OperatorConfig: &operatorOption.OperatorConfig{
				KubeProxyReplacement: kpr,
				EnableNodePort:       enableNodePort,
			},
			GatewayApiConfig: gatewayApiConfig{
				GatewayAPIServiceExternalTrafficPolicy: string(corev1.ServiceExternalTrafficPolicyCluster),
			},
		}
	}

	t.Run("disabled returns nil without checking CRDs", func(t *testing.T) {
		withEnableGatewayAPI(t, false)
		fcs, params := newParams(t, option.KubeProxyReplacementTrue, false)

		var calls atomic.Int32
		fcs.APIExtFakeClientset.PrependReactor("get", "customresourcedefinitions",
			func(action k8sTesting.Action) (bool, runtime.Object, error) {
				calls.Add(1)
				return false, nil, nil
			},
		)

		require.NoError(t, initGatewayAPIController(params))
		assert.Zero(t, calls.Load())
	})

	t.Run("missing KPR and NodePort returns nil without checking CRDs", func(t *testing.T) {
		withEnableGatewayAPI(t, true)
		fcs, params := newParams(t, option.KubeProxyReplacementFalse, false)

		var calls atomic.Int32
		fcs.APIExtFakeClientset.PrependReactor("get", "customresourcedefinitions",
			func(action k8sTesting.Action) (bool, runtime.Object, error) {
				calls.Add(1)
				return false, nil, nil
			},
		)

		require.NoError(t, initGatewayAPIController(params))
		assert.Zero(t, calls.Load())
	})

	t.Run("missing required CRDs returns fatal error", func(t *testing.T) {
		withEnableGatewayAPI(t, true)
		_, params := newParams(t, option.KubeProxyReplacementTrue, false)

		err := initGatewayAPIController(params)
		require.ErrorContains(t, err, "required Gateway API CRDs not found")
		assert.True(t, isCRDNotFound(err))
	})

	t.Run("transient API error on required CRD returns fatal error", func(t *testing.T) {
		withEnableGatewayAPI(t, true)
		fcs, params := newParams(t, option.KubeProxyReplacementTrue, false)
		transientErr := k8serrors.NewInternalError(errors.New("etcdserver: leader changed"))

		fcs.APIExtFakeClientset.PrependReactor("get", "customresourcedefinitions",
			func(action k8sTesting.Action) (bool, runtime.Object, error) {
				return true, nil, transientErr
			},
		)

		err := initGatewayAPIController(params)
		require.ErrorContains(t, err, "failed to check Gateway API CRDs")
		require.ErrorIs(t, err, transientErr)
		assert.False(t, isCRDNotFound(err))
	})

	t.Run("transient API error on optional CRD returns fatal error", func(t *testing.T) {
		withEnableGatewayAPI(t, true)
		fcs, params := newParams(t, option.KubeProxyReplacementTrue, false)
		installCRDs(t, fcs, requiredGVKs...)
		transientErr := k8serrors.NewForbidden(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, optionalGVKs[0].GroupKind().String(), errors.New("RBAC syncing"))

		fcs.APIExtFakeClientset.PrependReactor("get", "customresourcedefinitions",
			func(action k8sTesting.Action) (bool, runtime.Object, error) {
				getAction, ok := action.(k8sTesting.GetAction)
				require.True(t, ok)
				if getAction.GetName() == optionalGVKs[0].GroupKind().String() {
					return true, nil, transientErr
				}
				return false, nil, nil
			},
		)

		err := initGatewayAPIController(params)
		require.ErrorContains(t, err, "failed to check Gateway API CRDs")
		require.ErrorIs(t, err, transientErr)
		assert.False(t, isCRDNotFound(err))
	})
}

func TestRegisterSecretSync_CRDErrors(t *testing.T) {
	newParams := func(t *testing.T, enableSecretSync bool, kpr string, enableNodePort bool) (*k8sClientTestUtils.FakeClientset, gatewayAPIParams) {
		t.Helper()
		logger := hivetest.Logger(t)
		fcs, cs := k8sClientTestUtils.NewFakeClientset(logger)
		return fcs, gatewayAPIParams{
			Logger:    logger,
			K8sClient: cs,
			OperatorConfig: &operatorOption.OperatorConfig{
				KubeProxyReplacement: kpr,
				EnableNodePort:       enableNodePort,
			},
			GatewayApiConfig: gatewayApiConfig{
				EnableGatewayAPISecretsSync: enableSecretSync,
			},
		}
	}

	t.Run("Gateway API disabled skips CRD check", func(t *testing.T) {
		withEnableGatewayAPI(t, false)
		fcs, params := newParams(t, true, option.KubeProxyReplacementTrue, false)

		var calls atomic.Int32
		fcs.APIExtFakeClientset.PrependReactor("get", "customresourcedefinitions",
			func(action k8sTesting.Action) (bool, runtime.Object, error) {
				calls.Add(1)
				return false, nil, nil
			},
		)

		out, err := registerSecretSync(params)
		require.NoError(t, err)
		assert.Nil(t, out.SecretSyncRegistration)
		assert.Zero(t, calls.Load())
	})

	t.Run("secret sync disabled skips CRD check", func(t *testing.T) {
		withEnableGatewayAPI(t, true)
		fcs, params := newParams(t, false, option.KubeProxyReplacementTrue, false)

		var calls atomic.Int32
		fcs.APIExtFakeClientset.PrependReactor("get", "customresourcedefinitions",
			func(action k8sTesting.Action) (bool, runtime.Object, error) {
				calls.Add(1)
				return false, nil, nil
			},
		)

		out, err := registerSecretSync(params)
		require.NoError(t, err)
		assert.Nil(t, out.SecretSyncRegistration)
		assert.Zero(t, calls.Load())
	})

	t.Run("missing KPR and NodePort skips CRD check", func(t *testing.T) {
		withEnableGatewayAPI(t, true)
		fcs, params := newParams(t, true, option.KubeProxyReplacementFalse, false)

		var calls atomic.Int32
		fcs.APIExtFakeClientset.PrependReactor("get", "customresourcedefinitions",
			func(action k8sTesting.Action) (bool, runtime.Object, error) {
				calls.Add(1)
				return false, nil, nil
			},
		)

		out, err := registerSecretSync(params)
		require.NoError(t, err)
		assert.Nil(t, out.SecretSyncRegistration)
		assert.Zero(t, calls.Load())
	})

	t.Run("missing required CRDs returns error", func(t *testing.T) {
		withEnableGatewayAPI(t, true)
		_, params := newParams(t, true, option.KubeProxyReplacementTrue, false)

		out, err := registerSecretSync(params)
		require.ErrorContains(t, err, "failed to check Gateway API CRDs for secret sync")
		assert.True(t, isCRDNotFound(err))
		assert.Nil(t, out.SecretSyncRegistration)
	})

	t.Run("transient API error returns error", func(t *testing.T) {
		withEnableGatewayAPI(t, true)
		fcs, params := newParams(t, true, option.KubeProxyReplacementTrue, false)
		transientErr := io.EOF

		fcs.APIExtFakeClientset.PrependReactor("get", "customresourcedefinitions",
			func(action k8sTesting.Action) (bool, runtime.Object, error) {
				return true, nil, transientErr
			},
		)

		out, err := registerSecretSync(params)
		require.ErrorContains(t, err, "failed to check Gateway API CRDs for secret sync")
		require.ErrorIs(t, err, transientErr)
		assert.False(t, isCRDNotFound(err))
		assert.Nil(t, out.SecretSyncRegistration)
	})
}
