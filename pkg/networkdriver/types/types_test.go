// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package types

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDeviceManagerTypeTextRoundTrip(t *testing.T) {
	for d := range DeviceManagerTypeUnknown {
		text, err := d.MarshalText()
		require.NoError(t, err, "marshal %d", d)
		require.Equal(t, d.String(), string(text))

		var got DeviceManagerType
		require.NoError(t, got.UnmarshalText(text), "unmarshal %q", text)
		require.Equal(t, d, got)

		// Matching is case-insensitive.
		require.NoError(t, got.UnmarshalText([]byte(strings.ToUpper(string(text)))))
		require.Equal(t, d, got)
	}

	var got DeviceManagerType
	require.ErrorIs(t, got.UnmarshalText([]byte("nope")), errUnknownDeviceManagerType)
	_, err := DeviceManagerTypeUnknown.MarshalText()
	require.ErrorIs(t, err, errUnknownDeviceManagerType)
}
