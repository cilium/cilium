// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlRuntime "sigs.k8s.io/controller-runtime"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"
	mcsapiv1beta1 "sigs.k8s.io/mcs-api/pkg/apis/v1beta1"

	operatorOption "github.com/cilium/cilium/operator/option"
	"github.com/cilium/cilium/operator/pkg/ciliumenvoyconfig"
	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/operator/pkg/gateway-api/resource"
	"github.com/cilium/cilium/operator/pkg/model/translation"
	gatewayApiTranslation "github.com/cilium/cilium/operator/pkg/model/translation/gateway-api"
	"github.com/cilium/cilium/operator/pkg/secretsync"
	"github.com/cilium/cilium/pkg/backoff"
	mcsapitypes "github.com/cilium/cilium/pkg/clustermesh/mcsapi/types"
	"github.com/cilium/cilium/pkg/k8s/apis"
	"github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2alpha1"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/time"
)

// Cell manages the Gateway API related controllers.
const (
	defaultControllerName = "io.cilium/gateway-controller"
)

var Cell = cell.Module(
	"gateway-api",
	"Manages the Gateway API controllers",

	cell.Config(gatewayApiConfig{
		EnableGatewayAPISecretsSync:            true,
		EnableGatewayAPIProxyProtocol:          false,
		EnableGatewayAPIAppProtocol:            false,
		EnableGatewayAPIAlpn:                   false,
		GatewayAPIServiceExternalTrafficPolicy: "Cluster",
		GatewayAPISecretsNamespace:             "cilium-secrets",
		GatewayAPIXffNumTrustedHops:            0,

		GatewayAPIHostnetworkEnabled:           false,
		GatewayAPIHostnetworkNodelabelselector: "",
		GatewayAPIUseRemoteAddress:             true,
		GatewayAPIInferenceExtensionEnabled:    false,
		GatewayAPIInstallCRDs:                  false,
		GatewayAPICreateGatewayClass:           false,
		GatewayAPIGatewayClassHelmRelease:      "",
	}),

	// Expose the effective state.
	cell.Provide(newGatewayAPIStatus),
	// Private provider for preconditions - consumed by both initGatewayAPIController
	// and registerSecretSync to ensure consistent behavior
	cell.ProvidePrivate(newGatewayAPIPreconditions),

	cell.Invoke(initGatewayAPIController),
	cell.Provide(registerSecretSync),
	cell.Provide(registerFrontendTLSConfigMapSync),
)

// gatewayAPIPreconditions holds the result of Gateway API precondition checks.
// This is provided privately and consumed by both initGatewayAPIController
// and registerSecretSync to ensure consistent behavior.
type gatewayAPIPreconditions struct {
	// Enabled indicates all preconditions are met for Gateway API
	Enabled bool
	// InstalledOptionalKinds contains the GVKs of installed Gateway API CRDs
	InstalledOptionalKinds []schema.GroupVersionKind
}

// GatewayAPIStatus reports whether the Gateway API prerequisites are satisfied.
type GatewayAPIStatus struct {
	Enabled bool
}

func newGatewayAPIStatus(preconditions *gatewayAPIPreconditions) GatewayAPIStatus {
	return GatewayAPIStatus{Enabled: preconditions.Enabled}
}

// preconditionParams contains dependencies for checking Gateway API preconditions.
type preconditionParams struct {
	cell.In

	Logger           *slog.Logger
	K8sClient        k8sClient.Clientset
	Health           cell.Health
	OperatorConfig   *operatorOption.OperatorConfig
	GatewayApiConfig gatewayApiConfig
	CRDsConfig       apis.RegisterCRDsConfig
}

// crdDiscoveryTimeout is the maximum duration to retry CRD discovery on transient errors.
const crdDiscoveryTimeout = 30 * time.Second

// newGatewayAPIPreconditions checks all Gateway API preconditions and returns
// the result. This includes config checks, kube-proxy-replacement check,
// external traffic policy validation, and CRD discovery with retry logic.
func newGatewayAPIPreconditions(params preconditionParams) (*gatewayAPIPreconditions, error) {
	if !operatorOption.Config.EnableGatewayAPI {
		return &gatewayAPIPreconditions{Enabled: false}, nil
	}

	if !params.OperatorConfig.KubeProxyReplacement {
		params.Logger.Warn("Gateway API support requires kube-proxy-replacement enabled")
		return &gatewayAPIPreconditions{Enabled: false}, nil
	}

	if err := validateExternalTrafficPolicy(params.GatewayApiConfig, params.Logger); err != nil {
		return nil, err
	}

	// The Gateway API CRDs are installed here rather than when the operator
	// is elected leader together with the Cilium CRDs, as the Gateway API
	// controllers require them to be present to be constructed.
	if shouldInstallGatewayAPICRDs(params.OperatorConfig, params.GatewayApiConfig) &&
		!params.CRDsConfig.SkipCRDCreation && params.K8sClient.IsEnabled() {
		if err := installBundledCRDs(params.Logger, params.K8sClient, params.Health); err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), crdDiscoveryTimeout)
	defer cancel()

	return discoverCRDsWithRetry(ctx, params.K8sClient, params.Logger, params.Health)
}

// discoverCRDsWithRetry attempts to discover relevant Gateway API CRDs, retrying until
// context expires. Returns a fatal error forcing an operator restart if a required CRD is not
// installed at the supported version or discovery times out.
func discoverCRDsWithRetry(ctx context.Context, client k8sClient.Clientset, logger *slog.Logger, health cell.Health) (*gatewayAPIPreconditions, error) {
	logger.Info(
		"Checking for required and optional GatewayAPI resources",
		logfields.RequiredGVK, helpers.RequiredGVKs,
		logfields.OptionalGVK, helpers.AllOptionalKinds,
	)

	// Configure exponential backoff for CRD discovery.
	// This allows the operator to recover if API server is temporarily unavailable at startup.
	bo := backoff.Exponential{
		Logger: logger,
		Min:    200 * time.Millisecond,
		Max:    5 * time.Second,
		Factor: 2.0,
		Jitter: true,
		Name:   "gateway-api-crd-discovery",
	}

	for {
		installedOptionalKinds, err := checkCRDs(ctx, client, logger, helpers.RequiredGVKs, helpers.AllOptionalKinds)
		if err == nil {
			health.OK("Gateway API CRDs discovered")
			return &gatewayAPIPreconditions{
				Enabled:                true,
				InstalledOptionalKinds: installedOptionalKinds,
			}, nil
		}

		// Catch context expiry before classifying checkCRDs errors so a timed-out
		// discovery attempt is always reported as a timeout.
		if ctx.Err() != nil {
			logger.Error(
				"Gateway API CRD discovery timed out, operator will restart",
				logfields.Error, err,
			)
			health.Stopped("Gateway API CRD discovery timed out")
			return nil, fmt.Errorf("gateway API CRD discovery timed out: %w", err)
		}

		if isCRDNotFound(err) {
			logger.Error(
				"Required GatewayAPI resources are not found, please refer to docs for installation instructions",
				logfields.Error, err,
			)
			health.Stopped("Gateway API CRDs not installed")
			return nil, fmt.Errorf("required Gateway API CRDs not found: %w", err)
		}

		logger.Warn(
			"Failed to check GatewayAPI CRDs, will retry",
			logfields.Error, err,
		)
		health.Degraded("Gateway API initialization pending - retrying CRD discovery", err)

		if err := bo.Wait(ctx); err != nil {
			// Context expired during backoff wait - same handling as above.
			logger.Error(
				"Gateway API CRD discovery timed out, operator will restart",
				logfields.Error, err,
			)
			health.Stopped("Gateway API CRD discovery timed out")
			return nil, fmt.Errorf("gateway API CRD discovery timed out: %w", err)
		}
	}
}

type gatewayApiConfig struct {
	EnableGatewayAPISecretsSync            bool
	EnableGatewayAPIProxyProtocol          bool
	EnableGatewayAPIAppProtocol            bool
	EnableGatewayAPIAlpn                   bool
	GatewayAPIServiceExternalTrafficPolicy string
	GatewayAPISecretsNamespace             string
	GatewayAPIXffNumTrustedHops            uint32

	GatewayAPIHostnetworkEnabled           bool
	GatewayAPIHostnetworkNodelabelselector string
	GatewayAPIUseRemoteAddress             bool
	GatewayAPIInferenceExtensionEnabled    bool
	NodePortAddresses                      []netip.Prefix

	// GatewayAPIInstallCRDs installs and upgrades the Gateway API standard
	// channel CRDs bundled with Cilium. Only applicable if Gateway API
	// support is enabled.
	GatewayAPIInstallCRDs bool

	// GatewayAPICreateGatewayClass creates the default Cilium GatewayClass
	// if it doesn't exist.
	GatewayAPICreateGatewayClass bool

	// GatewayAPIGatewayClassHelmRelease is the Helm release
	// ("<namespace>/<name>") set as owner of the default GatewayClass created
	// by the operator, so that Helm can adopt it.
	GatewayAPIGatewayClassHelmRelease string
}

func (r gatewayApiConfig) Flags(flags *pflag.FlagSet) {
	flags.Bool("enable-gateway-api-secrets-sync", r.EnableGatewayAPISecretsSync, "Enables fan-in TLS secrets sync from multiple namespaces to singular namespace (specified by gateway-api-secrets-namespace flag)")
	flags.Bool("enable-gateway-api-proxy-protocol", r.EnableGatewayAPIProxyProtocol, "Enable proxy protocol for all GatewayAPI listeners. Note that _only_ Proxy protocol traffic will be accepted once this is enabled.")
	flags.Bool("enable-gateway-api-app-protocol", r.EnableGatewayAPIAppProtocol, "Enables Backend Protocol selection (GEP-1911) for Gateway API via appProtocol")
	flags.Bool("enable-gateway-api-alpn", r.EnableGatewayAPIAlpn, "Enables exposing ALPN with HTTP2 and HTTP/1.1 support for Gateway API")
	flags.Uint32("gateway-api-xff-num-trusted-hops", r.GatewayAPIXffNumTrustedHops, "The number of additional GatewayAPI proxy hops from the right side of the HTTP header to trust when determining the origin client's IP address.")
	flags.String("gateway-api-service-externaltrafficpolicy", r.GatewayAPIServiceExternalTrafficPolicy, "Kubernetes LoadBalancer Service externalTrafficPolicy for all Gateway instances.")
	flags.String("gateway-api-secrets-namespace", r.GatewayAPISecretsNamespace, "Namespace having tls secrets used by CEC for Gateway API")
	flags.Bool("gateway-api-hostnetwork-enabled", r.GatewayAPIHostnetworkEnabled, "Exposes Gateway listeners on the host network.")
	flags.Bool("gateway-api-use-remote-address", r.GatewayAPIUseRemoteAddress, "Use the immediate client's IP address as the origin client's IP address")
	flags.String("gateway-api-hostnetwork-nodelabelselector", r.GatewayAPIHostnetworkNodelabelselector, "Label selector that matches the nodes where the gateway listeners should be exposed. It's a list of comma-separated key-value label pairs. e.g. 'kubernetes.io/os=linux,kubernetes.io/hostname=kind-worker'")
	flags.Bool("gateway-api-inference-extension-enabled", r.GatewayAPIInferenceExtensionEnabled, "Enables the use Gateway API Inference Extension")
	flags.StringSlice("nodeport-addresses", nil, "A whitelist of CIDRs to limit which IPs are used for NodePort. Gateway status addresses of NodePort Gateways are limited to node addresses within these CIDRs.")
	flags.Bool("gateway-api-install-crds", r.GatewayAPIInstallCRDs, "Install and upgrade the Gateway API standard channel CRDs bundled with Cilium. Externally managed CRDs are never modified. Only applicable if Gateway API support is enabled.")
	flags.Bool("gateway-api-create-gateway-class", r.GatewayAPICreateGatewayClass, "Create the default Cilium GatewayClass if it doesn't exist. An existing GatewayClass is never modified.")
	flags.String("gateway-api-gateway-class-helm-release", r.GatewayAPIGatewayClassHelmRelease, "Helm release (<namespace>/<name>) set as owner of the default GatewayClass created by the operator, so that Helm can adopt it.")
}

type gatewayAPIParams struct {
	cell.In

	Logger             *slog.Logger
	CtrlRuntimeManager ctrlRuntime.Manager
	Scheme             *runtime.Scheme

	AgentConfig      *option.DaemonConfig
	OperatorConfig   *operatorOption.OperatorConfig
	MCSAPIConfig     mcsapitypes.MCSAPIConfig
	GatewayApiConfig gatewayApiConfig
	ProxyConfig      ciliumenvoyconfig.EnvoyProxyConfig

	// Preconditions is injected from private provider
	Preconditions *gatewayAPIPreconditions

	TranslationExtensions []TranslationExtension `group:"gateway-api-translation-extensions"`
	AdditionalResources   []resource.Resource    `group:"gateway-api-resources"`
}

func initGatewayAPIController(params gatewayAPIParams) error {
	if !params.Preconditions.Enabled {
		return nil
	}

	installedOptionalKinds := params.Preconditions.InstalledOptionalKinds

	// Handle MCS API CRDs
	if params.MCSAPIConfig.ShouldInstallMCSAPICrds() && !slices.Contains(installedOptionalKinds, mcsapiv1beta1.SchemeGroupVersion.WithKind(helpers.ServiceImportKind)) {
		// We can just assume ServiceImport are installed if we are going to install it
		installedOptionalKinds = append(installedOptionalKinds, mcsapiv1beta1.SchemeGroupVersion.WithKind(helpers.ServiceImportKind))
	}

	if err := registerGatewayAPITypesToScheme(params.Scheme, installedOptionalKinds); err != nil {
		return err
	}

	if err := v2alpha1.AddToScheme(params.Scheme); err != nil {
		return err
	}

	if params.GatewayApiConfig.GatewayAPICreateGatewayClass {
		if err := createDefaultGatewayClass(context.Background(), params.Logger, params.CtrlRuntimeManager.GetClient(), params.GatewayApiConfig.GatewayAPIGatewayClassHelmRelease); err != nil {
			// Gateway API support doesn't depend on the default GatewayClass.
			params.Logger.Error("Failed to create the default GatewayClass", logfields.Error, err)
		}
	}

	cfg := translation.Config{
		SecretsNamespace: params.GatewayApiConfig.GatewayAPISecretsNamespace,
		ServiceConfig: translation.ServiceConfig{
			ExternalTrafficPolicy: params.GatewayApiConfig.GatewayAPIServiceExternalTrafficPolicy,
		},
		HostNetworkConfig: translation.HostNetworkConfig{
			Enabled:           params.GatewayApiConfig.GatewayAPIHostnetworkEnabled,
			NodeLabelSelector: translation.ParseNodeLabelSelector(params.GatewayApiConfig.GatewayAPIHostnetworkNodelabelselector),
		},
		IPConfig: translation.IPConfig{
			IPv4Enabled: params.AgentConfig.EnableIPv4,
			IPv6Enabled: params.AgentConfig.EnableIPv6,
		},
		ListenerConfig: translation.ListenerConfig{
			UseProxyProtocol:         params.GatewayApiConfig.EnableGatewayAPIProxyProtocol,
			UseAlpn:                  params.GatewayApiConfig.EnableGatewayAPIAlpn,
			StreamIdleTimeoutSeconds: params.ProxyConfig.ProxyStreamIdleTimeoutSeconds,
		},
		ClusterConfig: translation.ClusterConfig{
			IdleTimeoutSeconds:       params.ProxyConfig.ProxyIdleTimeoutSeconds,
			MaxRequestsPerConnection: params.ProxyConfig.ProxyMaxRequestsPerConnection,
			UseAppProtocol:           params.GatewayApiConfig.EnableGatewayAPIAppProtocol,
		},
		RouteConfig: translation.RouteConfig{
			HostNameSuffixMatch: true,
		},
		OriginalIPDetectionConfig: translation.OriginalIPDetectionConfig{
			XFFNumTrustedHops: params.GatewayApiConfig.GatewayAPIXffNumTrustedHops,
			UseRemoteAddress:  params.GatewayApiConfig.GatewayAPIUseRemoteAddress,
		},
	}
	cecTranslator := translation.NewCECTranslator(cfg)

	gatewayAPITranslator := gatewayApiTranslation.NewTranslator(cecTranslator, cfg)
	var nodeLabelSelector v1.LabelSelector
	if cfg.HostNetworkConfig.NodeLabelSelector != nil {
		nodeLabelSelector = v1.LabelSelector{MatchLabels: cfg.HostNetworkConfig.NodeLabelSelector.MatchLabels}
	}

	if err := registerReconcilers(
		params.CtrlRuntimeManager,
		gatewayAPITranslator,
		params.Logger,
		defaultControllerName,
		installedOptionalKinds,
		cfg.HostNetworkConfig.Enabled,
		nodeLabelSelector,
		params.GatewayApiConfig.GatewayAPIInferenceExtensionEnabled,
		params.GatewayApiConfig.NodePortAddresses,
		params.TranslationExtensions,
		params.AdditionalResources,
	); err != nil {
		return fmt.Errorf("failed to create gateway controller: %w", err)
	}

	return nil
}

// secretSyncParams contains dependencies for secret synchronization registration.
type secretSyncParams struct {
	cell.In

	Logger             *slog.Logger
	CtrlRuntimeManager ctrlRuntime.Manager
	GatewayApiConfig   gatewayApiConfig

	// Preconditions is injected from private provider
	Preconditions *gatewayAPIPreconditions
}

// registerSecretSync registers the Gateway API for secret synchronization based on TLS secrets referenced
// by a Cilium Gateway resource.
func registerSecretSync(params secretSyncParams) secretsync.SecretSyncRegistrationOut {
	if !params.Preconditions.Enabled {
		return secretsync.SecretSyncRegistrationOut{}
	}

	if !params.GatewayApiConfig.EnableGatewayAPISecretsSync {
		return secretsync.SecretSyncRegistrationOut{}
	}

	handler := NewSecretSyncHandler(params.CtrlRuntimeManager.GetClient(), params.Logger, defaultControllerName)
	secretSyncRegistration := &secretsync.SecretSyncRegistration{
		RefObject:            &gatewayv1.Gateway{},
		RefObjectEnqueueFunc: handler.EnqueueTLSSecrets(),
		RefObjectCheckFunc:   handler.IsReferencedByGateway,
		SecretsNamespace:     params.GatewayApiConfig.GatewayAPISecretsNamespace,
	}

	if helpers.HasListenerSetSupport(params.CtrlRuntimeManager.GetScheme()) {
		secretSyncRegistration.AdditionalWatches = append(secretSyncRegistration.AdditionalWatches, secretsync.AdditionalWatch{
			RefObject:            &gatewayv1.ListenerSet{},
			RefObjectEnqueueFunc: handler.EnqueueListenerSetTLSSecrets(),
		})
	}

	return secretsync.SecretSyncRegistrationOut{
		SecretSyncRegistration: secretSyncRegistration,
		ConfigMapSyncRegistration: &secretsync.ConfigMapSyncRegistration{
			RefObject:            &gatewayv1.BackendTLSPolicy{},
			RefObjectEnqueueFunc: handler.EnqueueBackendTLSPolicyConfigMaps(),
			RefObjectCheckFunc:   handler.ConfigMapIsReferencedInGateway,
			SecretsNamespace:     params.GatewayApiConfig.GatewayAPISecretsNamespace,
		},
	}
}

// registerFrontendTLSConfigMapSync registers Gateway API for ConfigMap synchronization based on
// CA certificates referenced in Gateway frontend TLS validation (mTLS).
func registerFrontendTLSConfigMapSync(params secretSyncParams) secretsync.SecretSyncRegistrationOut {
	if !params.Preconditions.Enabled {
		return secretsync.SecretSyncRegistrationOut{}
	}

	if !params.GatewayApiConfig.EnableGatewayAPISecretsSync {
		return secretsync.SecretSyncRegistrationOut{}
	}

	handler := NewSecretSyncHandler(params.CtrlRuntimeManager.GetClient(), params.Logger, defaultControllerName)

	return secretsync.SecretSyncRegistrationOut{
		ConfigMapSyncRegistration: &secretsync.ConfigMapSyncRegistration{
			RefObject:            &gatewayv1.Gateway{},
			RefObjectEnqueueFunc: handler.EnqueueFrontendTLSConfigMapsGateway(),
			RefObjectCheckFunc:   handler.FrontendTLSConfigMapIsReferenced,
			SecretsNamespace:     params.GatewayApiConfig.GatewayAPISecretsNamespace,
			AdditionalWatches: []secretsync.AdditionalWatch{
				{
					RefObject:            &gatewayv1.ReferenceGrant{},
					RefObjectEnqueueFunc: handler.EnqueueFrontendTLSConfigMapsReferenceGrant(),
				},
			},
		},
	}
}

func validateExternalTrafficPolicy(cfg gatewayApiConfig, logger *slog.Logger) error {
	if cfg.GatewayAPIHostnetworkEnabled && cfg.GatewayAPIServiceExternalTrafficPolicy != "" {
		logger.Warn("Gateway API host networking is enabled, externalTrafficPolicy will be ignored.")
		return nil
	} else if cfg.GatewayAPIServiceExternalTrafficPolicy == string(corev1.ServiceExternalTrafficPolicyCluster) ||
		cfg.GatewayAPIServiceExternalTrafficPolicy == string(corev1.ServiceExternalTrafficPolicyLocal) {
		return nil
	}
	return fmt.Errorf("invalid externalTrafficPolicy: %s", cfg.GatewayAPIServiceExternalTrafficPolicy)
}

// isCRDNotFound returns true if err indicates that a CRD (or its requested
// version) is not installed in the cluster.
func isCRDNotFound(err error) bool {
	return k8serrors.IsNotFound(err) || errors.Is(err, k8sClient.ErrCRDVersionNotFound)
}

// checkCRDs checks if required and optional CRDs are installed at their supported
// versions. Missing optional CRDs are ignored, required CRDs will return an error.
func checkCRDs(ctx context.Context, clientset k8sClient.Clientset, logger *slog.Logger, requiredGVKs, optionalGVKs []schema.GroupVersionKind) ([]schema.GroupVersionKind, error) {
	var res error
	var presentOptionalGVKs []schema.GroupVersionKind

	for _, gvk := range requiredGVKs {
		if err := k8sClient.CheckCRD(ctx, clientset, gvk); err != nil {
			res = errors.Join(res, err)
		}
	}

	for _, optionalGVK := range optionalGVKs {
		if err := k8sClient.CheckCRD(ctx, clientset, optionalGVK); err != nil {
			if isCRDNotFound(err) {
				logger.DebugContext(ctx, "CRD is not present, will not handle it", logfields.OptionalGVK, optionalGVK)
			} else {
				res = errors.Join(res, err)
			}
			continue
		}
		// note that the .Kind field contains the _resource_ name -
		// the plural, lowercase version of the name.
		presentOptionalGVKs = append(presentOptionalGVKs, optionalGVK)
	}

	return presentOptionalGVKs, res
}

// registerReconcilers registers Gateway API reconcilers to the controller-runtime library manager.
// optionalKinds are previously autodetected based on what CRDs are present in the cluster.
func registerReconcilers(
	mgr ctrlRuntime.Manager,
	translator translation.Translator,
	logger *slog.Logger,
	controllerName string,
	installedOptionalCRDs []schema.GroupVersionKind,
	hostNetworkEnabled bool,
	hostNetworkLabel v1.LabelSelector,
	inferenceExtensionEnabled bool,
	nodePortAddresses []netip.Prefix,
	translationExtensions []TranslationExtension,
	additionalResources []resource.Resource,
) error {
	translationExtensions, err := orderTranslationExtensions(translationExtensions)
	if err != nil {
		return fmt.Errorf("failed to configure Gateway translation extensions: %w", err)
	}

	requiredReconcilers := []interface {
		SetupWithManager(mgr ctrlRuntime.Manager) error
	}{
		newGatewayClassReconciler(mgr, logger, controllerName),
		newGatewayReconciler(mgr, translator, logger, controllerName, hostNetworkEnabled, hostNetworkLabel, inferenceExtensionEnabled, nodePortAddresses, translationExtensions, additionalResources),
		newGammaReconciler(mgr, translator, logger, controllerName),
		newGatewayClassConfigReconciler(mgr, logger),
		newEndpointSliceReconciler(mgr, logger),
	}

	for _, r := range requiredReconcilers {
		if err := r.SetupWithManager(mgr); err != nil {
			return fmt.Errorf("failed to setup reconciler: %w", err)
		}
	}

	// Unlike the other optional CRDs, InferencePool is gated by an explicit flag.
	// Warn user if it is enabled but the CRD is missing
	if inferenceExtensionEnabled && !slices.ContainsFunc(installedOptionalCRDs, func(gvk schema.GroupVersionKind) bool {
		return gvk.Kind == helpers.InferencePoolKind
	}) {
		logger.Error("Gateway API Inference Extension is enabled but the InferencePool CRD is not installed, InferencePool support is disabled. Please refer to the docs for installation instructions",
			logfields.OptionalGVK, helpers.GatewayIEV1GVK(helpers.InferencePoolKind))
	}

	// To add a new optionalKind, remember you also need to add the GVK into
	// the optionalGVKs global.
	// Note that optionalKinds contains the lower-case, plural version of the
	// name.
	for _, gvk := range installedOptionalCRDs {
		switch gvk.Kind {
		case helpers.TCPRouteKind:
			// TCPRoute is reconciled by the Gateway API reconciler, but log that the
			// support has been successfully enabled.
			logger.Info("TCPRoute CRD is installed, TCPRoute support is enabled")
		case helpers.UDPRouteKind:
			// UDPRoute is reconciled by the Gateway API reconciler, but log that the
			// support has been successfully enabled.
			logger.Info("UDPRoute CRD is installed, UDPRoute support is enabled")
		case helpers.ListenerSetKind:
			// ListenerSet is reconciled by the Gateway API reconciler, but log that the
			// support has been successfully enabled.
			logger.Info("ListenerSet CRD is installed, ListenerSet support is enabled")
		case helpers.ServiceImportKind:
			// we don't need a reconciler, but we do need to tell folks that the
			// support is working.
			logger.Info("ServiceImport CRD is installed, ServiceImport support is enabled")
		case helpers.InferencePoolKind:
			// inform the user that inference pool are  being used
			if inferenceExtensionEnabled {
				logger.Info("InferencePool CRD is installed and Gateway API Inference Extension is enabled, Inference Pool is enabled")
			} else {
				logger.Error("InferencePool CRDs are installed but not enabled. Please refer to the docs for installation instructions")
			}
		default:
			panic(fmt.Sprintf("No reconciler available for GVK %s", gvk))
		}
	}
	return nil
}

func registerGatewayAPITypesToScheme(scheme *runtime.Scheme, optionalKinds []schema.GroupVersionKind) error {
	// Autodetection of installed types means we have to add things to the scheme
	// ourselves for non-Standard GroupVersions, we can't use the generated
	// functions.

	addToSchema := make(map[fmt.Stringer]func(s *runtime.Scheme) error)

	// Install all required GVKs.
	for _, gvk := range helpers.RequiredGVKs {
		addToSchema[gvk] = func(s *runtime.Scheme) error {
			s.AddKnownTypes(
				gvk.GroupVersion(),
				helpers.GetConcreteObject(gvk),
				helpers.GetConcreteListObject(gvk),
			)
			metav1.AddToGroupVersion(s, gvk.GroupVersion())
			return nil
		}
	}

	// We can also safely install the v1beta1 resources, as these are legacy
	// and also included in the Standard install
	addToSchema[gatewayv1beta1.GroupVersion] = gatewayv1beta1.Install

	for _, optionalKind := range optionalKinds {
		// Note that we're using the full GVK as the map key here - this is fine
		// because the key is just a fmt.Stringer
		// We need to do this because there needs to be one entry
		//
		// Note that these calls are usually done using the package-level
		// AddToScheme, but we can't use that here because we want to only
		// enable things on a per-resource basis.
		addToSchema[optionalKind] = func(s *runtime.Scheme) error {
			s.AddKnownTypes(
				optionalKind.GroupVersion(),
				helpers.GetConcreteObject(optionalKind),
				helpers.GetConcreteListObject(optionalKind),
			)
			metav1.AddToGroupVersion(s, optionalKind.GroupVersion())
			return nil
		}
	}

	for gv, f := range addToSchema {
		if err := f(scheme); err != nil {
			return fmt.Errorf("failed to add types from %s to scheme: %w", gv, err)
		}
	}

	return nil
}
