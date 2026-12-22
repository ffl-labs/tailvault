// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fakes

import "reflect"

// dc returns a deep copy of v (slices, maps, pointers and interfaces are
// copied recursively; unexported fields are copied shallowly). The fake Store
// uses it so callers never share memory with stored state, as with a real DB.
func dc[T any](v T) T {
	rv := reflect.ValueOf(&v).Elem()
	out := reflect.New(rv.Type()).Elem()
	out.Set(copyValue(rv))
	return out.Interface().(T)
}

func copyValue(src reflect.Value) reflect.Value {
	switch src.Kind() {
	case reflect.Slice:
		if src.IsNil() {
			return src
		}
		dst := reflect.MakeSlice(src.Type(), src.Len(), src.Len())
		for i := range src.Len() {
			dst.Index(i).Set(copyValue(src.Index(i)))
		}
		return dst
	case reflect.Map:
		if src.IsNil() {
			return src
		}
		dst := reflect.MakeMapWithSize(src.Type(), src.Len())
		for it := src.MapRange(); it.Next(); {
			dst.SetMapIndex(it.Key(), copyValue(it.Value()))
		}
		return dst
	case reflect.Pointer:
		if src.IsNil() {
			return src
		}
		dst := reflect.New(src.Type().Elem())
		dst.Elem().Set(copyValue(src.Elem()))
		return dst
	case reflect.Interface:
		if src.IsNil() {
			return src
		}
		dst := reflect.New(src.Type()).Elem()
		dst.Set(copyValue(src.Elem()))
		return dst
	case reflect.Struct:
		dst := reflect.New(src.Type()).Elem()
		dst.Set(src)
		for i := range src.NumField() {
			if f := dst.Field(i); f.CanSet() {
				f.Set(copyValue(src.Field(i)))
			}
		}
		return dst
	}
	return src
}
