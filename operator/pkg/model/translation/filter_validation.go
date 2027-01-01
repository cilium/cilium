package translation

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	tcpproxyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	"google.golang.org/protobuf/proto"

	"github.com/cilium/cilium/operator/pkg/model"
)

func validateEnvoyFilterName(name string) error {
	if name == "" || !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return fmt.Errorf("invalid Envoy filter name %q", name)
	}
	return nil
}

func validateEnvoyFilterConfig(message proto.Message) error {
	if message == nil || !message.ProtoReflect().IsValid() {
		return fmt.Errorf("empty Envoy filter configuration")
	}
	if config, ok := message.(interface{ ValidateAll() error }); ok {
		return config.ValidateAll()
	}
	return nil
}

func ValidateTLSNetworkFilters(filters []model.NetworkFilter) error {
	for _, filter := range filters {
		if err := validateEnvoyFilterName(filter.Name); err != nil {
			return err
		}
		if filter.Config == nil {
			return fmt.Errorf("missing configuration for TLS network filter %q", filter.Name)
		}
		if filter.Name == tcpProxyType || filter.Config.MessageIs(&tcpproxyv3.TcpProxy{}) {
			return fmt.Errorf("TLS network filter %q conflicts with the terminal TCP proxy", filter.Name)
		}
		message, err := filter.Config.UnmarshalNew()
		if err != nil {
			return fmt.Errorf("decode configuration for TLS network filter %q: %w", filter.Name, err)
		}
		if err := validateEnvoyFilterConfig(message); err != nil {
			return fmt.Errorf("invalid configuration for TLS network filter %q: %w", filter.Name, err)
		}
	}
	return nil
}
