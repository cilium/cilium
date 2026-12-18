// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tests

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDummyLinkNames(t *testing.T) {
	// Abridged 'db/show devices --format=json' output: one indented JSON
	// object per device, separated by newlines.
	out := []byte(`{
  "Index": 1,
  "Name": "lo",
  "Type": "device",
  "Selected": false
}
{
  "Index": 7,
  "Name": "nd-a-0",
  "HardwareAddr": "aa:bb:cc:dd:ee:ff",
  "Type": "dummy",
  "Selected": false
}
{
  "Index": 8,
  "Name": "eth0",
  "Type": "veth",
  "Selected": true
}
{
  "Index": 9,
  "Name": "nd-a-1",
  "Type": "dummy",
  "Selected": false
}
`)

	names, err := dummyLinkNames(out)
	require.NoError(t, err)
	assert.Equal(t, []string{"nd-a-0", "nd-a-1"}, names)

	names, err = dummyLinkNames(nil)
	require.NoError(t, err)
	assert.Empty(t, names)

	_, err = dummyLinkNames([]byte(`{"Name": "nd-a-0", "Type": "dum`))
	require.Error(t, err)
}
