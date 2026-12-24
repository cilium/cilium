package extensioninputs

import "reflect"

type Inputs struct {
	values map[reflect.Type]any
}

func New() Inputs {
	return Inputs{values: make(map[reflect.Type]any)}
}

func Set[T any](extensions Inputs, value T) {
	extensions.values[reflect.TypeFor[T]()] = value
}

func Get[T any](extensions Inputs) (T, bool) {
	value, ok := extensions.values[reflect.TypeFor[T]()].(T)
	return value, ok
}
