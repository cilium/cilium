// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package labels

// ParseSelectDotLabel returns a selecting label representation of the given
// string. Unlike ParseSelectLabel it expects the source separator to be '.'.
func ParseSelectDotLabel(str string) Label {
	return parseSelectLabel(str, k8sSourceDelimiter)
}
