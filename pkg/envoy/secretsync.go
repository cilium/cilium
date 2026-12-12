// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package envoy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_extensions_tls_v3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"

	"github.com/cilium/cilium/pkg/crypto/tlsvalidate"
	"github.com/cilium/cilium/pkg/envoy/xds"
	"github.com/cilium/cilium/pkg/k8s/resource"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	"github.com/cilium/cilium/pkg/logging/logfields"
	syncnames "github.com/cilium/cilium/pkg/secretsync/names"
)

const (
	tlsCrtAttribute = "tls.crt"
	tlsKeyAttribute = "tls.key"

	// Key for CA certificate is fixed as 'ca.crt' even though is not as "standard"
	// as 'tls.crt' and 'tls.key' are via k8s tls secret type.
	caCrtAttribute = "ca.crt"

	// Key for the TLS session ticket key is fixed as 'tls.sessionticket.key' even though is not as "standard"
	// as 'tls.crt' and 'tls.key' are via k8s tls secret type.
	//
	// The value must contain exactly 80 bytes of cryptographically-secure random data.
	//
	// In addition to the main key that is used to encrypt new sessions, up to 9 additional keys
	// can be defined. All keys are candidates for decrypting received tickets. This allows for
	// easy rotation of keys by, for example, putting the new key first, and the previous key second.
	// Additional keys are defined by using the Secret key 'tls.sessionticket.key.[1-9]'
	tlsSessionTicketKeyAttribute = "tls.sessionticket.key"

	// Key for a generic Envoy secret is fixed as 'generic' even though is not as "standard"
	// as 'tls.crt' and 'tls.key' are via k8s tls secret type.
	genericSecretAttribute = "generic"
)

// secretSyncer is responsible to sync K8s TLS Secrets in pre-defined namespaces
// via xDS SDS to Envoy.
type secretSyncer struct {
	logger         *slog.Logger
	envoyXdsServer XDSServer
	recorder       record.EventRecorder
}

func newSecretSyncer(logger *slog.Logger, envoyXdsServer XDSServer, recorder record.EventRecorder) *secretSyncer {
	return &secretSyncer{
		logger:         logger,
		envoyXdsServer: envoyXdsServer,
		recorder:       recorder,
	}
}

func (r *secretSyncer) handleSecretEvent(ctx context.Context, event resource.Event[*slim_corev1.Secret]) error {
	scopedLogger := r.logger.With(
		logfields.K8sNamespace, event.Key.Namespace,
		logfields.ResourceName, event.Key.Name,
	)

	var err error

	switch event.Kind {
	case resource.Upsert:
		scopedLogger.Debug("Received Secret upsert event")
		err = r.upsertK8sSecretV1(ctx, event.Object)
		if err != nil {
			scopedLogger.Error("failed to handle Secret upsert", logfields.Error, err)
			err = fmt.Errorf("failed to handle Secret upsert: %w", err)
		}
	case resource.Delete:
		scopedLogger.Debug("Received Secret delete event")
		err = r.deleteK8sSecretV1(ctx, event.Key)
		if err != nil {
			scopedLogger.Error("failed to handle Secret delete", logfields.Error, err)
			err = fmt.Errorf("failed to handle Secret delete: %w", err)
		}
	}

	event.Done(err)

	return err
}

// updateK8sSecretV1 performs Envoy upsert operation for added or updated secret.
func (r *secretSyncer) upsertK8sSecretV1(ctx context.Context, secret *slim_corev1.Secret) error {
	if secret == nil {
		return errors.New("secret is nil")
	}

	if err := tlsvalidate.SecretData(secret.Data); err != nil {
		r.logger.ErrorContext(ctx, "Skipping SDS update for Secret with invalid TLS material",
			logfields.K8sNamespace, secret.Namespace,
			logfields.ResourceName, secret.Name,
			logfields.Error, err,
		)
		r.recorder.Eventf(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{
			Namespace: secret.Namespace, Name: secret.Name, UID: secret.UID,
		}}, corev1.EventTypeWarning, "InvalidTLSMaterial", "SDS Secret validation failed: %v", err)
		// A change to the Secret will enqueue a new event.
		return nil
	}

	envoySecret := r.k8sToEnvoySecret(secret)
	if envoySecret == nil {
		return nil
	}

	resource := xds.Resources{
		Secrets: map[string]*envoy_extensions_tls_v3.Secret{
			getEnvoySecretName(secret.GetNamespace(), secret.GetName()): envoySecret,
		},
	}
	// UpsertEnvoyResources does not Wait for an Envoy response when only Secrets are upserted.
	return r.envoyXdsServer.UpsertEnvoyResources(ctx, resource, nil)
}

// deleteK8sSecretV1 makes sure the related secret values in Envoy SDS is removed.
func (r *secretSyncer) deleteK8sSecretV1(ctx context.Context, key resource.Key) error {
	if len(key.Namespace) == 0 || len(key.Name) == 0 {
		return errors.New("key has empty namespace and/or name")
	}
	secretName := getEnvoySecretName(key.Namespace, key.Name)
	resource := xds.Resources{
		Secrets: map[string]*envoy_extensions_tls_v3.Secret{
			secretName: {
				// For deletion, only the name is required.
				Name: secretName,
			},
		},
	}
	// DeleteEnvoyResources does not Wait for an Envoy response when only Secrets are deleted.
	return r.envoyXdsServer.DeleteEnvoyResources(ctx, resource, nil)
}

// k8sToEnvoySecret converts k8s secret object to envoy TLS secret object
func (r *secretSyncer) k8sToEnvoySecret(secret *slim_corev1.Secret) *envoy_extensions_tls_v3.Secret {
	if secret == nil {
		return nil
	}
	envoySecret := &envoy_extensions_tls_v3.Secret{
		Name: getEnvoySecretName(secret.GetNamespace(), secret.GetName()),
	}
	managedTickets := syncnames.IsGatewaySessionTicketSecretName(secret.GetName())

	switch {
	case !managedTickets && (len(secret.Data[tlsCrtAttribute]) > 0 || len(secret.Data[tlsKeyAttribute]) > 0):
		envoySecret.Type = &envoy_extensions_tls_v3.Secret_TlsCertificate{
			TlsCertificate: &envoy_extensions_tls_v3.TlsCertificate{
				CertificateChain: &envoy_config_core_v3.DataSource{
					Specifier: &envoy_config_core_v3.DataSource_InlineBytes{
						InlineBytes: secret.Data[tlsCrtAttribute],
					},
				},
				PrivateKey: &envoy_config_core_v3.DataSource{
					Specifier: &envoy_config_core_v3.DataSource_InlineBytes{
						InlineBytes: secret.Data[tlsKeyAttribute],
					},
				},
			},
		}

	case !managedTickets && len(secret.Data[caCrtAttribute]) > 0:
		envoySecret.Type = &envoy_extensions_tls_v3.Secret_ValidationContext{
			ValidationContext: &envoy_extensions_tls_v3.CertificateValidationContext{
				TrustedCa: &envoy_config_core_v3.DataSource{
					Specifier: &envoy_config_core_v3.DataSource_InlineBytes{
						InlineBytes: secret.Data[caCrtAttribute],
					},
				},
				// TODO: Consider support for other ValidationContext config.
			},
		}

	case managedTickets || len(secret.Data[tlsSessionTicketKeyAttribute]) > 0:
		previousKeySlots := 9
		if managedTickets {
			previousKeySlots = 1
		}
		keys := r.getTLSSessionTicketKeys(secret.Data, previousKeySlots)
		if managedTickets && len(keys) == 0 {
			return nil
		}
		envoySecret.Type = &envoy_extensions_tls_v3.Secret_SessionTicketKeys{
			SessionTicketKeys: &envoy_extensions_tls_v3.TlsSessionTicketKeys{
				Keys: keys,
			},
		}

	case len(secret.Data[genericSecretAttribute]) > 0:
		envoySecret.Type = &envoy_extensions_tls_v3.Secret_GenericSecret{
			GenericSecret: &envoy_extensions_tls_v3.GenericSecret{
				Secret: &envoy_config_core_v3.DataSource{
					Specifier: &envoy_config_core_v3.DataSource_InlineBytes{
						InlineBytes: secret.Data[genericSecretAttribute],
					},
				},
			},
		}
	// If we don't match any other keys, and there is only one key in the Secret,
	// then we need to drop it into a Generic Envoy secret. This is mainly for
	// handling Header secret values.
	case len(secret.Data) == 1:
		for _, data := range secret.Data {
			envoySecret.Type = &envoy_extensions_tls_v3.Secret_GenericSecret{
				GenericSecret: &envoy_extensions_tls_v3.GenericSecret{
					Secret: &envoy_config_core_v3.DataSource{
						Specifier: &envoy_config_core_v3.DataSource_InlineBytes{
							InlineBytes: data,
						},
					},
				},
			}
		}
	default:
		return nil
	}

	return envoySecret
}

func getEnvoySecretName(namespace, name string) string {
	return syncnames.SourceSDSSecretName(types.NamespacedName{Namespace: namespace, Name: name})
}

func (r *secretSyncer) getTLSSessionTicketKeys(data map[string]slim_corev1.Bytes, previousKeySlots int) []*envoy_config_core_v3.DataSource {
	datasourceKeys := []*envoy_config_core_v3.DataSource{}

	if len(data[tlsSessionTicketKeyAttribute]) != 80 {
		r.logger.Debug("Skipping TLS session ticket key due to not matching size of 80 chars",
			logfields.Size, len(data[tlsSessionTicketKeyAttribute]),
			logfields.Key, tlsSessionTicketKeyAttribute,
		)

		// Skipping all additional keys
		return nil
	}

	// main session encryption key
	datasourceKeys = append(datasourceKeys, &envoy_config_core_v3.DataSource{
		Specifier: &envoy_config_core_v3.DataSource_InlineBytes{
			InlineBytes: data[tlsSessionTicketKeyAttribute],
		},
	})

	// additional keys
	for i := 1; i <= previousKeySlots; i++ {
		key := fmt.Sprintf("%s.%d", tlsSessionTicketKeyAttribute, i)

		if len(data[key]) == 0 {
			continue
		}

		if len(data[key]) != 80 {
			r.logger.Debug("Skipping TLS session ticket key due to not matching size of 80 chars",
				logfields.Size, len(data[key]),
				logfields.Key, key,
			)

			// Skipping all additional keys
			continue
		}

		datasourceKeys = append(datasourceKeys, &envoy_config_core_v3.DataSource{
			Specifier: &envoy_config_core_v3.DataSource_InlineBytes{
				InlineBytes: data[key],
			},
		})
	}

	return datasourceKeys
}
