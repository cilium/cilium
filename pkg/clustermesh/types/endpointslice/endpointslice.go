// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpointslice

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"github.com/klauspost/compress/zstd"
	discoveryv1 "k8s.io/api/discovery/v1"
	apimachineryvalidation "k8s.io/apimachinery/pkg/api/validation"
	metavalidation "k8s.io/apimachinery/pkg/apis/meta/v1/validation"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/cilium/cilium/pkg/clustermesh/types/endpointslice/internal"
	slim_core_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_discovery_v1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/discovery/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/kvstore"
	"github.com/cilium/cilium/pkg/kvstore/store"
)

// EndpointSliceStorePrefix is the kvstore prefix of the shared store
//
// WARNING - STABLE API: Changing the structure or values of this will
// break backwards compatibility
var EndpointSliceStorePrefix = kvstore.JoinKey(kvstore.BaseKeyPrefix, "state", "endpointslices", "v1")

func init() {
	kvstore.RegisterCommandTranscoder(
		func() kvstore.TranscodableJSON { return &ClusterEndpointSlice{} },
		EndpointSliceStorePrefix,
		kvstore.StateToCachePrefix(EndpointSliceStorePrefix),
	)
}

// ClusterEndpointSlice is the definition of an EndpointSlice in a cluster.
//
// WARNING - STABLE API: Any change to this structure must be done in a
// backwards compatible way.
type ClusterEndpointSlice internal.ClusterEndpointSlice

func (eps *ClusterEndpointSlice) String() string {
	return eps.Cluster + "/" + eps.Namespace + "/" + eps.Name
}

// NamespacedName returns the namespace and service name
func (eps *ClusterEndpointSlice) NamespacedName() types.NamespacedName {
	return types.NamespacedName{Name: eps.Name, Namespace: eps.Namespace}
}

// GetKeyName returns the kvstore key to be used for the global service
func (eps *ClusterEndpointSlice) GetKeyName() string {
	// WARNING - STABLE API: Changing the structure of the key may break
	// backwards compatibility
	return kvstore.JoinKey(eps.Cluster, eps.Namespace, eps.Name)
}

// ToShallowSlimEndpointSlice converts the ClusterEndpointSlice. The returned
// EndpointSlice is a shallow copy and therefore not safe to mutate.
func (eps *ClusterEndpointSlice) ToShallowSlimEndpointSlice() *slim_discovery_v1.EndpointSlice {
	return &slim_discovery_v1.EndpointSlice{
		ObjectMeta: slim_metav1.ObjectMeta{
			Name:        eps.Name,
			Namespace:   eps.Namespace,
			Labels:      eps.Labels,
			Annotations: eps.Annotations,
		},
		AddressType: eps.AddressType,
		Endpoints:   eps.Endpoints,
		Ports:       eps.Ports,
	}
}

// maxDecodedSize bounds decoder memory to guard against crafted payloads. The
// selected 16MB limit provides ample margin for every legitimate EndpointSlice.
const maxDecodeSize = 16 << 20

var (
	zstdEncoderPool sync.Pool
	zstdDecoderPool sync.Pool
)

func getZstdEncoder() (*zstd.Encoder, error) {
	if encoder := zstdEncoderPool.Get(); encoder != nil {
		return encoder.(*zstd.Encoder), nil
	}

	return zstd.NewWriter(nil)
}

func getZstdDecoder() (*zstd.Decoder, error) {
	if decoder := zstdDecoderPool.Get(); decoder != nil {
		return decoder.(*zstd.Decoder), nil
	}

	return zstd.NewReader(nil, zstd.WithDecoderMaxMemory(maxDecodeSize))
}

// Marshal returns the cluster EndpointSlice object as zstd-compressed protobuf
func (eps *ClusterEndpointSlice) Marshal() ([]byte, error) {
	data, err := (*internal.ClusterEndpointSlice)(eps).Marshal()
	if err != nil {
		return nil, err
	}

	encoder, err := getZstdEncoder()
	if err != nil {
		return nil, err
	}
	defer zstdEncoderPool.Put(encoder)

	return encoder.EncodeAll(data, nil), nil
}

// Unmarshal parses the zstd-compressed protobuf byte slice and updates
// the ClusterEndpointSlice receiver
func (eps *ClusterEndpointSlice) Unmarshal(_ string, data []byte) error {
	decoder, err := getZstdDecoder()
	if err != nil {
		return err
	}
	defer zstdDecoderPool.Put(decoder)

	data, err = decoder.DecodeAll(data, nil)
	if err != nil {
		return err
	}

	if err := (*internal.ClusterEndpointSlice)(eps).Unmarshal(data); err != nil {
		return err
	}

	return eps.validate()
}

// MarshalJSON returns the cluster EndpointSlice object as JSON byte slice.
func (eps *ClusterEndpointSlice) MarshalJSON() ([]byte, error) {
	return json.Marshal((*internal.ClusterEndpointSlice)(eps))
}

// UnmarshalJSON parses the JSON byte slice and updates the ClusterEndpointSlice receiver.
func (eps *ClusterEndpointSlice) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, (*internal.ClusterEndpointSlice)(eps)); err != nil {
		return err
	}

	return eps.validate()
}

var (
	maxPorts               = 20000
	supportedPortProtocols = sets.New(
		slim_core_v1.ProtocolTCP,
		slim_core_v1.ProtocolUDP,
		slim_core_v1.ProtocolSCTP,
	)
)

// This is a copy of upstream validatePorts from
// https://github.com/kubernetes/kubernetes/blob/6dabbdc67bca2a1c0519234773cf7f088cdb3c7f/pkg/apis/discovery/validation/validation.go#L152
func validatePorts(endpointPorts []slim_discovery_v1.EndpointPort, fldPath *field.Path) field.ErrorList {
	allErrs := field.ErrorList{}

	if len(endpointPorts) > maxPorts {
		allErrs = append(allErrs, field.TooMany(fldPath, len(endpointPorts), maxPorts))
		return allErrs
	}

	// Even though a sets.Set would be more idiomatic, we use a []string here to avoid
	// extra allocations (especially since there are presumably only a few ports anyway).
	portNames := make([]string, 0, len(endpointPorts))
	for i, endpointPort := range endpointPorts {
		idxPath := fldPath.Index(i)

		// NOTE: endpointPort.Name can never be nil in the Kubernetes case but
		//       but we need to add a check here to prevent crashing against
		//       malformed/rogue data
		if endpointPort.Name == nil {
			allErrs = append(allErrs, field.Invalid(idxPath.Child("name"), endpointPort.Name, "nil name"))
		} else {
			if len(*endpointPort.Name) > 0 {
				// NOTE: reimplement apivalidation.ValidateDNS1123Label here to avoid
				//       importing this new package just because of that
				for _, msg := range validation.IsDNS1123Label(*endpointPort.Name) {
					allErrs = append(allErrs, field.Invalid(idxPath.Child("name"), *endpointPort.Name, msg))
				}
			}

			if slices.Contains(portNames, *endpointPort.Name) {
				allErrs = append(allErrs, field.Duplicate(idxPath.Child("name"), endpointPort.Name))
			} else {
				portNames = append(portNames, *endpointPort.Name)
			}
		}

		if endpointPort.Protocol == nil {
			allErrs = append(allErrs, field.Required(idxPath.Child("protocol"), ""))
		} else if !supportedPortProtocols.Has(*endpointPort.Protocol) {
			allErrs = append(allErrs, field.NotSupported(idxPath.Child("protocol"), *endpointPort.Protocol, sets.List(supportedPortProtocols)))
		}

		// NOTE: AppProtocol is not present in our slim API, its validation was removed
	}

	return allErrs
}

func (eps *ClusterEndpointSlice) validate() error {
	switch {
	case eps.Cluster == "":
		return errors.New("cluster is unset")
	case eps.Namespace == "":
		return errors.New("namespace is unset")
	case eps.Name == "":
		return errors.New("name is unset")
	case eps.AddressType != slim_discovery_v1.AddressTypeIPv4 && eps.AddressType != slim_discovery_v1.AddressTypeIPv6:
		return errors.New("address type is invalid")
	}
	if errs := validation.IsDNS1123Label(eps.Namespace); len(errs) != 0 {
		return fmt.Errorf("invalid namespace %q: %v", eps.Namespace, errs)
	}
	if errs := validation.IsDNS1123Subdomain(eps.Name); len(errs) != 0 {
		return fmt.Errorf("invalid endpoint slice name %q: %v", eps.Name, errs)
	}
	if errs := metavalidation.ValidateLabels(eps.Labels, field.NewPath("labels")); len(errs) != 0 {
		return fmt.Errorf("invalid labels: %v", errs)
	}
	if errs := apimachineryvalidation.ValidateAnnotations(eps.Annotations, field.NewPath("annotations")); len(errs) != 0 {
		return fmt.Errorf("invalid annotations: %v", errs)
	}
	if serviceName := eps.Labels[discoveryv1.LabelServiceName]; serviceName != "" {
		if errs := validation.IsDNS1123Label(serviceName); len(errs) != 0 {
			return fmt.Errorf("invalid service name %q: %v", serviceName, errs)
		}
	}

	for _, endpoint := range eps.Endpoints {
		if endpoint.NodeName != nil {
			if errs := validation.IsDNS1123Subdomain(*endpoint.NodeName); len(errs) != 0 {
				return fmt.Errorf("invalid endpoint node name %q: %v", *endpoint.NodeName, errs)
			}
		}
		for _, address := range endpoint.Addresses {
			switch eps.AddressType {
			case slim_discovery_v1.AddressTypeIPv4:
				addr, err := netip.ParseAddr(address)
				if err != nil || !addr.Is4() {
					return fmt.Errorf("invalid IPv4 endpoint address: %s", address)
				}
			case slim_discovery_v1.AddressTypeIPv6:
				addr, err := netip.ParseAddr(address)
				if err != nil || !addr.Is6() || addr.Zone() != "" {
					return fmt.Errorf("invalid IPv6 endpoint address: %s", address)
				}
			}
		}
	}
	if errs := validatePorts(eps.Ports, field.NewPath("ports")); len(errs) != 0 {
		return fmt.Errorf("invalid ports: %v", errs)
	}

	return nil
}

// ValidatingClusterEndpointSlice wraps a ClusterEndpointSlice to perform additional
// validation at unmarshal time.
//
// +protobuf=false
type ValidatingClusterEndpointSlice struct {
	ClusterEndpointSlice

	validators []clusterEndpointSliceValidator
}

type clusterEndpointSliceValidator func(key string, eps *ClusterEndpointSlice) error

func (ceps *ValidatingClusterEndpointSlice) Unmarshal(key string, data []byte) error {
	if err := ceps.ClusterEndpointSlice.Unmarshal(key, data); err != nil {
		return err
	}

	for _, validator := range ceps.validators {
		if err := validator(key, &ceps.ClusterEndpointSlice); err != nil {
			return err
		}
	}

	return nil
}

// ClusterNameValidator returns a validator enforcing that the cluster field
// of the unmarshaled service matches the provided one.
func ClusterNameValidator(clusterName string) clusterEndpointSliceValidator {
	return func(_ string, eps *ClusterEndpointSlice) error {
		if eps.Cluster != clusterName {
			return fmt.Errorf("unexpected cluster name: got %s, expected %s", eps.Cluster, clusterName)
		}
		return nil
	}
}

// NamespacedNameValidator returns a validator enforcing that the namespaced
// name of the unmarshaled service matches the kvstore key.
func NamespacedNameValidator() clusterEndpointSliceValidator {
	return func(key string, eps *ClusterEndpointSlice) error {
		if got := eps.NamespacedName().String(); got != key {
			return fmt.Errorf("namespaced name does not match key: got %s, expected %s", got, key)
		}
		return nil
	}
}

// ClusterIDValidator returns a validator enforcing that the cluster ID of the
// unmarshaled service matches the provided one. The access to the provided
// clusterID value is not synchronized, and it shall not be mutated concurrently.
func ClusterIDValidator(clusterID *uint32) clusterEndpointSliceValidator {
	return func(_ string, eps *ClusterEndpointSlice) error {
		if eps.ClusterID != *clusterID {
			return fmt.Errorf("unexpected cluster ID: got %d, expected %d", eps.ClusterID, *clusterID)
		}
		return nil
	}
}

// KeyCreator returns a store.KeyCreator for ClusterEndpointSlices, configuring the
// specified extra validators.
func KeyCreator(validators ...clusterEndpointSliceValidator) store.KeyCreator {
	return func() store.Key {
		return &ValidatingClusterEndpointSlice{validators: validators}
	}
}
