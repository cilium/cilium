package translation

import (
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/cilium/cilium/operator/pkg/model"
)

type HTTPFilterPriority struct {
	Name  string
	Order int
}

type HTTPFilterPriorityProvider interface {
	HTTPFilterPriorities() []HTTPFilterPriority
}

func HTTPFilterName(kind schema.GroupKind, name string) string {
	return kind.String() + "/" + name
}

func (definitions HTTPFilterDefinitions) Add(
	contribution HTTPFilterDefinitions, kind schema.GroupKind, extension any,
) error {
	if len(contribution) == 0 {
		return nil
	}

	provider, ok := extension.(HTTPFilterPriorityProvider)
	if !ok {
		return fmt.Errorf("extension %T does not declare HTTP filter priorities", extension)
	}
	priorities := provider.HTTPFilterPriorities()
	prefix := HTTPFilterName(kind, "")
	for name, definition := range contribution {
		if localName, qualified := strings.CutPrefix(name, prefix); !qualified || localName == "" {
			return fmt.Errorf("HTTP filter definition %q must use its GroupKind prefix %q", name, prefix)
		}
		if !definition.hasConfig() {
			return fmt.Errorf("invalid HTTP filter definition %q", name)
		}
		if err := validateEnvoyFilterName(name); err != nil {
			return err
		}
		if _, exists := definitions[name]; exists {
			return fmt.Errorf("conflicting HTTP filter definitions for %q", name)
		}
		if !slices.Contains(priorities, definition.Priority) {
			return fmt.Errorf("HTTP filter definition %q uses undeclared priority %+v", name, definition.Priority)
		}
		if definition.Config != nil {
			if err := validateHTTPFilterConfig(definition.Config); err != nil {
				return fmt.Errorf("invalid configuration for HTTP filter %q: %w", name, err)
			}
		}
		definitions[name] = definition
	}
	return nil
}

func (definitions HTTPFilterDefinitions) ValidateActivation(activation model.HTTPFilterActivation) error {
	config, err := definitions.routeConfigForActivation(activation)
	if err != nil || config == nil {
		return err
	}
	if err := validateHTTPFilterConfig(config); err != nil {
		return fmt.Errorf("invalid route configuration for HTTP filter %q: %w", activation.Name, err)
	}
	return nil
}

func (definitions HTTPFilterDefinitions) routeConfigForActivation(
	activation model.HTTPFilterActivation,
) (HTTPFilterConfig, error) {
	definition, found := definitions[activation.Name]
	if !found || !definition.hasConfig() {
		return nil, fmt.Errorf("missing definition for HTTP route filter %q", activation.Name)
	}
	if err := validateEnvoyFilterName(activation.Name); err != nil {
		return nil, err
	}
	if activation.ConfigKey == "" {
		if definition.RequireConfigKey {
			return nil, fmt.Errorf("HTTP filter %q requires a non-empty ConfigKey", activation.Name)
		}
		return nil, nil
	}
	config := definition.RouteConfigs[activation.ConfigKey]
	if config == nil {
		return nil, fmt.Errorf("missing route configuration for HTTP filter %q", activation.Name)
	}
	return config, nil
}

func validateHTTPFilterConfig(config HTTPFilterConfig) error {
	message, err := config.EnvoyConfig()
	if err != nil {
		return err
	}
	return validateEnvoyFilterConfig(message)
}

func (definition HTTPFilterDefinition) hasConfig() bool {
	return (definition.Config == nil) != (definition.Build == nil)
}
