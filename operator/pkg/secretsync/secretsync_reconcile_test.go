// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package secretsync_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	gateway_api "github.com/cilium/cilium/operator/pkg/gateway-api"
	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/indexers"
	"github.com/cilium/cilium/operator/pkg/ingress"
	"github.com/cilium/cilium/operator/pkg/secretsync"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	syncnames "github.com/cilium/cilium/pkg/secretsync/names"
)

var secretsNamespace = "cilium-secrets-test"

const testSecretSyncControllerName = "example.com/test-gateway-controller"

func withGatewaySecretIndexes(b *fake.ClientBuilder) *fake.ClientBuilder {
	return b.
		WithIndex(&gatewayv1.Gateway{}, helpers.GatewaySecretIndex, indexers.IndexGatewayBySecret).
		WithIndex(&gatewayv1.ListenerSet{}, helpers.ListenerSetSecretIndex, indexers.IndexListenerSetBySecret)
}

var secretFixture = []client.Object{
	&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: secretsNamespace,
			Name:      "test-synced-secret-no-source",
			Labels: map[string]string{
				secretsync.OwningSecretNamespace: "test",
				secretsync.OwningSecretName:      "synced-secret-no-source",
			},
		},
	},
	&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "synced-secret-no-reference",
		},
	},
	&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: secretsNamespace,
			Name:      "test-synced-secret-no-reference",
			Labels: map[string]string{
				secretsync.OwningSecretNamespace: "test",
				secretsync.OwningSecretName:      "synced-secret-no-reference",
			},
		},
	},
	&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "synced-secret-with-source-and-ref",
		},
	},
	&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: secretsNamespace,
			Name:      "test-synced-secret-with-source-and-ref",
			Labels: map[string]string{
				secretsync.OwningSecretNamespace: "test",
				secretsync.OwningSecretName:      "synced-secret-with-source-and-ref",
			},
		},
	},
	&gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cilium",
		},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: testSecretSyncControllerName,
		},
	},
	&gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "valid-gateway",
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "cilium",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "https",
					Port:     443,
					Hostname: ptr.To[gatewayv1.Hostname]("*.cilium.io"),
					Protocol: "HTTPS",
					TLS: &gatewayv1.ListenerTLSConfig{
						CertificateRefs: []gatewayv1.SecretObjectReference{
							{
								Name: "synced-secret-with-source-and-ref",
							},
							{
								Name: "secret-with-ref-not-synced",
							},
						},
					},
				},
			},
		},
	},
	&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "secret-with-ref-not-synced",
		},
	},
	&gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{
			Name: "third-party",
		},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: "third-party",
		},
	},
	&gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "valid-gateway-non-cilium",
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "third-party",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "https",
					Port:     443,
					Hostname: ptr.To[gatewayv1.Hostname]("*.acme.io"),
					Protocol: "HTTPS",
					TLS: &gatewayv1.ListenerTLSConfig{
						CertificateRefs: []gatewayv1.SecretObjectReference{
							{
								Name: "secret-with-non-cilium-ref",
							},
						},
					},
				},
			},
		},
	},
	&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "secret-shared-not-synced",
		},
	},
	&gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "valid-gateway-shared",
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "cilium",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "https",
					Port:     443,
					Hostname: ptr.To[gatewayv1.Hostname]("*.cilium.io"),
					Protocol: "HTTPS",
					TLS: &gatewayv1.ListenerTLSConfig{
						CertificateRefs: []gatewayv1.SecretObjectReference{
							{
								Name: "secret-shared-not-synced",
							},
						},
					},
				},
			},
		},
	},
	&networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "valid-ingress-cilium",
		},
		Spec: networkingv1.IngressSpec{
			IngressClassName: ptr.To("cilium"),
			TLS: []networkingv1.IngressTLS{
				{
					Hosts:      []string{"*.cilium.io"},
					SecretName: "secret-shared-not-synced",
				},
			},
		},
	},
}

func Test_SecretSync_Reconcile(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	c := withGatewaySecretIndexes(fake.NewClientBuilder().
		WithScheme(testScheme()).
		WithObjects(secretFixture...)).
		Build()

	gatewayHandler := gateway_api.NewSecretSyncHandler(c, logger, testSecretSyncControllerName)

	r := secretsync.NewSecretSyncReconciler(c, logger, record.NewFakeRecorder(1), []*secretsync.SecretSyncRegistration{
		{
			RefObject:            &gatewayv1.Gateway{},
			RefObjectEnqueueFunc: gatewayHandler.EnqueueTLSSecrets(),
			RefObjectCheckFunc:   gatewayHandler.IsReferencedByGateway,
			SecretsNamespace:     secretsNamespace,
		},
		{
			RefObject:            &networkingv1.Ingress{},
			RefObjectEnqueueFunc: ingress.EnqueueReferencedTLSSecrets(c, logger),
			RefObjectCheckFunc:   ingress.IsReferencedByCiliumIngress,
			SecretsNamespace:     secretsNamespace + "-2",
		},
	},
		time.Minute,
		0.1,
	)

	t.Run("delete synced secret if source secret doesn't exist", func(t *testing.T) {
		result, err := r.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: "test",
				Name:      "synced-secret-no-source",
			},
		})
		require.NoError(t, err)
		// This one should not be requeued, as it doesn't exist any more.
		require.Equal(t, ctrl.Result{}, result)

		secret := &corev1.Secret{}
		err = c.Get(t.Context(), types.NamespacedName{Namespace: secretsNamespace, Name: "test-synced-secret-no-source"}, secret)

		require.Error(t, err)
		require.ErrorContains(t, err, "secrets \"test-synced-secret-no-source\" not found")
	})

	t.Run("delete synced secret if source secret isn't referenced by a CIlium Gateway resource", func(t *testing.T) {
		result, err := r.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: "test",
				Name:      "synced-secret-no-reference",
			},
		})
		require.NoError(t, err)
		// This one should not be requeued, as it is not referenced by a Gateway resource.
		require.Equal(t, ctrl.Result{}, result)

		secret := &corev1.Secret{}
		err = c.Get(t.Context(), types.NamespacedName{Namespace: secretsNamespace, Name: "test-synced-secret-no-reference"}, secret)

		require.Error(t, err)
		require.ErrorContains(t, err, "secrets \"test-synced-secret-no-reference\" not found")
	})

	t.Run("keep synced secret if source secret exists and is referenced by a Gateway resource", func(t *testing.T) {
		result, err := r.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: "test",
				Name:      "synced-secret-with-source-and-ref",
			},
		})
		require.NoError(t, err)
		require.True(t, resultHasResync(result))

		secret := &corev1.Secret{}
		err = c.Get(t.Context(), syncedSecretKey(secretsNamespace, "test", "synced-secret-with-source-and-ref"), secret)
		require.NoError(t, err)
	})

	t.Run("don't create synced secret for source secret that is referenced by a non Cilium Gateway resource", func(t *testing.T) {
		result, err := r.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: "test",
				Name:      "secret-with-non-cilium-ref",
			},
		})
		require.NoError(t, err)
		// This one should not be requeued, as it is not referenced by a Cilium Gateway resource.
		require.Equal(t, ctrl.Result{}, result)

		secret := &corev1.Secret{}
		err = c.Get(t.Context(), syncedSecretKey(secretsNamespace, "test", "secret-with-non-cilium-ref"), secret)

		require.True(t, k8sErrors.IsNotFound(err))
	})

	t.Run("create synced secret for source secret that is referenced by a Cilium Gateway resource", func(t *testing.T) {
		result, err := r.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: "test",
				Name:      "secret-with-ref-not-synced",
			},
		})
		require.NoError(t, err)
		require.True(t, resultHasResync(result))

		secret := &corev1.Secret{}
		err = c.Get(t.Context(), syncedSecretKey(secretsNamespace, "test", "secret-with-ref-not-synced"), secret)
		require.NoError(t, err)
		requireSourceAnnotations(t, secret, secretsync.SourceKindSecret, "test", "secret-with-ref-not-synced")
	})

	t.Run("create synced secret in multiple namespaces for source secret that is referenced by a Gateway and Ingress", func(t *testing.T) {
		result, err := r.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: "test",
				Name:      "secret-shared-not-synced",
			},
		})
		require.NoError(t, err)
		require.True(t, resultHasResync(result))

		err = c.Get(t.Context(), syncedSecretKey(secretsNamespace, "test", "secret-shared-not-synced"), &corev1.Secret{})
		require.NoError(t, err)

		err = c.Get(t.Context(), syncedSecretKey(secretsNamespace+"-2", "test", "secret-shared-not-synced"), &corev1.Secret{})
		require.NoError(t, err)
	})

	t.Run("delete synced secret in ingress namespace after deleting the Ingress resource", func(t *testing.T) {
		ingress := networkingv1.Ingress{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "test",
				Name:      "valid-ingress-cilium",
			},
		}

		var err error
		err = c.Delete(t.Context(), &ingress)
		require.NoError(t, err)

		result, err := r.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: "test",
				Name:      "secret-shared-not-synced",
			},
		})
		require.NoError(t, err)
		// This should resync because it's still referred to by the Gateway resource.
		require.True(t, resultHasResync(result))

		err = c.Get(t.Context(), syncedSecretKey(secretsNamespace, "test", "secret-shared-not-synced"), &corev1.Secret{})
		require.NoError(t, err)

		err = c.Get(t.Context(), syncedSecretKey(secretsNamespace+"-2", "test", "secret-shared-not-synced"), &corev1.Secret{})
		require.True(t, k8sErrors.IsNotFound(err))
	})
}

func TestSecretSyncReconcileValidation(t *testing.T) {
	for _, registrations := range [][]string{
		{"unvalidated", "validated"},
		{"validated", "unvalidated"},
	} {
		t.Run(registrations[0]+" registration first", func(t *testing.T) {
			original := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: "tenant", Name: "cert"},
				Data:       map[string][]byte{"tls.crt": []byte("invalid")},
			}
			c := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(original).Build()

			var regs []*secretsync.SecretSyncRegistration
			for _, name := range registrations {
				reg := &secretsync.SecretSyncRegistration{
					RefObjectCheckFunc: func(context.Context, client.Client, *slog.Logger, *corev1.Secret) bool {
						return true
					},
					SecretsNamespace: secretsNamespace,
				}
				if name == "validated" {
					reg.ValidateSecretData = func(data map[string][]byte) error {
						if string(data["tls.crt"]) == "invalid" {
							return errors.New("invalid data")
						}
						return nil
					}
				}
				regs = append(regs, reg)
			}

			recorder := record.NewFakeRecorder(2)
			r := secretsync.NewSecretSyncReconciler(c, hivetest.Logger(t), recorder, regs, time.Minute, 0)
			sourceKey := client.ObjectKeyFromObject(original)
			targetKey := syncedSecretKey(secretsNamespace, sourceKey.Namespace, sourceKey.Name)
			req := ctrl.Request{NamespacedName: sourceKey}

			_, err := r.Reconcile(t.Context(), req)
			require.NoError(t, err)
			require.True(t, k8sErrors.IsNotFound(c.Get(t.Context(), targetKey, &corev1.Secret{})))
			require.Len(t, recorder.Events, 1)
			require.Contains(t, <-recorder.Events, "Warning InvalidTLSMaterial Secret validation failed")

			for _, tt := range []struct {
				source, synced string
			}{
				{source: "first valid certificate", synced: "first valid certificate"},
				{source: "invalid", synced: "first valid certificate"},
				{source: "second valid certificate", synced: "second valid certificate"},
			} {
				require.NoError(t, c.Get(t.Context(), sourceKey, original))
				original.Data["tls.crt"] = []byte(tt.source)
				require.NoError(t, c.Update(t.Context(), original))

				_, err := r.Reconcile(t.Context(), req)
				require.NoError(t, err)

				synced := &corev1.Secret{}
				require.NoError(t, c.Get(t.Context(), targetKey, synced))
				require.Equal(t, []byte(tt.synced), synced.Data["tls.crt"])
			}
			require.Len(t, recorder.Events, 1)
			require.Contains(t, <-recorder.Events, "Warning InvalidTLSMaterial Secret validation failed")
		})
	}
}

var secretFixtureTypeChange = []client.Object{
	&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "cert-tls",
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			"tls.crt": []byte("cert"),
			"tls.key": []byte("key"),
		},
	},
	&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: secretsNamespace,
			Name:      syncnames.SyncedSecretName(types.NamespacedName{Namespace: "test", Name: "cert-tls"}),
			UID:       "stale-opaque-uid",
			Labels: map[string]string{
				secretsync.OwningSecretNamespace: "test",
				secretsync.OwningSecretName:      "cert-tls",
			},
		},
		Type: corev1.SecretTypeOpaque,
	},
	&gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{
			Name: "cilium",
		},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: testSecretSyncControllerName,
		},
	},
	&gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "tls-gateway",
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "cilium",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "https",
					Port:     443,
					Hostname: ptr.To[gatewayv1.Hostname]("*.cilium.io"),
					Protocol: "HTTPS",
					TLS: &gatewayv1.ListenerTLSConfig{
						CertificateRefs: []gatewayv1.SecretObjectReference{
							{Name: "cert-tls"},
						},
					},
				},
			},
		},
	},
}

func Test_SecretSync_Reconcile_TypeChange(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	c := withGatewaySecretIndexes(fake.NewClientBuilder().
		WithScheme(testScheme()).
		WithObjects(secretFixtureTypeChange...)).
		Build()

	gatewayHandler := gateway_api.NewSecretSyncHandler(c, logger, testSecretSyncControllerName)

	r := secretsync.NewSecretSyncReconciler(c, logger, record.NewFakeRecorder(1), []*secretsync.SecretSyncRegistration{
		{
			RefObject:            &gatewayv1.Gateway{},
			RefObjectEnqueueFunc: gatewayHandler.EnqueueTLSSecrets(),
			RefObjectCheckFunc:   gatewayHandler.IsReferencedByGateway,
			SecretsNamespace:     secretsNamespace,
		},
	},
		time.Minute,
		0.1,
	)

	t.Run("synced secret type is updated when source secret type changes", func(t *testing.T) {
		synced := &corev1.Secret{}
		err := c.Get(t.Context(), syncedSecretKey(secretsNamespace, "test", "cert-tls"), synced)
		require.NoError(t, err)
		require.Equal(t, corev1.SecretTypeOpaque, synced.Type)

		result, err := r.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: "test",
				Name:      "cert-tls",
			},
		})
		require.NoError(t, err)
		require.True(t, resultHasResync(result))
		synced = &corev1.Secret{}
		err = c.Get(t.Context(), syncedSecretKey(secretsNamespace, "test", "cert-tls"), synced)
		require.NoError(t, err)
		require.Equal(t, corev1.SecretTypeTLS, synced.Type, "synced secret should adopt the source secret's type")
		require.Equal(t, []byte("cert"), synced.Data["tls.crt"])
		require.Equal(t, []byte("key"), synced.Data["tls.key"])
		require.NotEqual(t, types.UID("stale-opaque-uid"), synced.UID,
			"synced secret must be recreated (new UID) since Secret.Type is immutable")
	})
}

var secretFixtureDefaultSecret = []client.Object{
	&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      "unsynced-secret-no-reference",
		},
	},
}

func Test_SecretSync_Reconcile_WithDefaultSecret(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	c := withGatewaySecretIndexes(fake.NewClientBuilder().
		WithScheme(testScheme()).
		WithObjects(secretFixtureDefaultSecret...)).
		Build()
	gatewayHandler := gateway_api.NewSecretSyncHandler(c, logger, testSecretSyncControllerName)
	r := secretsync.NewSecretSyncReconciler(c, logger, record.NewFakeRecorder(1), []*secretsync.SecretSyncRegistration{
		{
			RefObject:            &gatewayv1.Gateway{},
			RefObjectEnqueueFunc: gatewayHandler.EnqueueTLSSecrets(),
			RefObjectCheckFunc:   gatewayHandler.IsReferencedByGateway,
			SecretsNamespace:     secretsNamespace,
			DefaultSecret: &secretsync.DefaultSecret{
				Namespace: "test",
				Name:      "unsynced-secret-no-reference",
			},
		},
	},
		time.Minute,
		0.1,
	)

	t.Run("create synced secret for source secret that is the default secret and therefore doesn't need to be referenced by any Cilium Gateway resource", func(t *testing.T) {
		result, err := r.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: "test",
				Name:      "unsynced-secret-no-reference",
			},
		})
		require.NoError(t, err)
		require.True(t, resultHasResync(result))

		secret := &corev1.Secret{}
		err = c.Get(t.Context(), syncedSecretKey(secretsNamespace, "test", "unsynced-secret-no-reference"), secret)
		require.NoError(t, err)
		requireSourceAnnotations(t, secret, secretsync.SourceKindSecret, "test", "unsynced-secret-no-reference")
	})
}

func Test_SecretSync_Reconcile_SourceNameCollision(t *testing.T) {
	logger := hivetest.Logger(t, hivetest.LogLevel(slog.LevelDebug))

	first := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "secret-prod"},
		Data:       map[string][]byte{"tls.crt": []byte("first")},
	}
	second := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a-secret", Name: "prod"},
		Data:       map[string][]byte{"tls.crt": []byte("second")},
	}

	c := fake.NewClientBuilder().
		WithScheme(testScheme()).
		WithObjects(first, second).
		Build()

	referenced := map[types.NamespacedName]struct{}{
		{Namespace: first.Namespace, Name: first.Name}:   {},
		{Namespace: second.Namespace, Name: second.Name}: {},
	}
	r := secretsync.NewSecretSyncReconciler(c, logger, record.NewFakeRecorder(1), []*secretsync.SecretSyncRegistration{
		{
			RefObjectCheckFunc: func(_ context.Context, _ client.Client, _ *slog.Logger, obj *corev1.Secret) bool {
				_, ok := referenced[types.NamespacedName{Namespace: obj.Namespace, Name: obj.Name}]
				return ok
			},
			SecretsNamespace: secretsNamespace,
		},
	}, time.Minute, 0.1)

	for _, source := range []*corev1.Secret{first, second} {
		result, err := r.Reconcile(t.Context(), ctrl.Request{
			NamespacedName: types.NamespacedName{Namespace: source.Namespace, Name: source.Name},
		})
		require.NoError(t, err)
		require.True(t, resultHasResync(result))
	}

	firstSynced := &corev1.Secret{}
	err := c.Get(t.Context(), syncedSecretKey(secretsNamespace, first.Namespace, first.Name), firstSynced)
	require.NoError(t, err)
	require.Equal(t, []byte("first"), firstSynced.Data["tls.crt"])
	requireSourceAnnotations(t, firstSynced, secretsync.SourceKindSecret, first.Namespace, first.Name)

	secondSynced := &corev1.Secret{}
	err = c.Get(t.Context(), syncedSecretKey(secretsNamespace, second.Namespace, second.Name), secondSynced)
	require.NoError(t, err)
	require.Equal(t, []byte("second"), secondSynced.Data["tls.crt"])
	requireSourceAnnotations(t, secondSynced, secretsync.SourceKindSecret, second.Namespace, second.Name)
	require.NotEqual(t, firstSynced.Name, secondSynced.Name)
}

func syncedSecretKey(secretsNamespace, sourceNamespace, sourceName string) types.NamespacedName {
	return types.NamespacedName{
		Namespace: secretsNamespace,
		Name: syncnames.SyncedSecretName(types.NamespacedName{
			Namespace: sourceNamespace,
			Name:      sourceName,
		}),
	}
}

func requireSourceAnnotations(t *testing.T, secret *corev1.Secret, kind, namespace, name string) {
	t.Helper()
	require.Equal(t, kind, secret.Annotations[secretsync.SourceKindAnnotation])
	require.Equal(t, namespace, secret.Annotations[secretsync.SourceNamespaceAnnotation])
	require.Equal(t, name, secret.Annotations[secretsync.SourceNameAnnotation])
}

func testScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()

	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(ciliumv2.AddToScheme(scheme))
	utilruntime.Must(gatewayv1.AddToScheme(scheme))

	return scheme
}

// resultHasResync returns true if the Result
// has a resync interval defined that is greater
// that 0.
func resultHasResync(result ctrl.Result) bool {
	return result.RequeueAfter > 0
}
