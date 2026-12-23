package translation

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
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
