// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fwdproxy

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/x509"
	"io"
	"reflect"
	"testing"
)

func bufioReader(r io.Reader) *bufio.Reader { return bufio.NewReader(r) }

func x509ECDER(k *ecdsa.PrivateKey) ([]byte, error) { return x509.MarshalECPrivateKey(k) }

// assertNoKeyAPI fails if any exported method of *Proxy returns a type that
// could carry the CA private key, or if Proxy has an exported field.
func assertNoKeyAPI(t *testing.T) {
	t.Helper()
	typ := reflect.TypeOf(&Proxy{})
	for i := 0; i < typ.NumMethod(); i++ {
		m := typ.Method(i)
		for j := 0; j < m.Type.NumOut(); j++ {
			out := m.Type.Out(j).String()
			if out == "*ecdsa.PrivateKey" || out == "crypto.Signer" || out == "*fwdproxy.authority" {
				t.Errorf("method %s exposes %s", m.Name, out)
			}
		}
	}
	for i := 0; i < typ.Elem().NumField(); i++ {
		if f := typ.Elem().Field(i); f.IsExported() {
			t.Errorf("exported Proxy field %s", f.Name)
		}
	}
}
