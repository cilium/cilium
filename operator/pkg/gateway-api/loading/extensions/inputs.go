// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package extensions

import (
	"reflect"
)

type Inputs struct {
	values map[reflect.Type]any
}

func New() Inputs {
	return Inputs{values: make(map[reflect.Type]any)}
}

func (i *Inputs) Set[T any](value T) {
	i.values[reflect.TypeFor[T]()] = value
}

func (i *Inputs) Get[T any]() (T, bool) {
	value, ok := i.values[reflect.TypeFor[T]()].(T)
	return value, ok
}
