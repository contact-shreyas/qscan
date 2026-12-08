// Test fixture: a mix of quantum-vulnerable and PQC-safe Go crypto.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

func main() {
	rsa.GenerateKey(rand.Reader, 3072)
	ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	dk, _ := mlkem.GenerateKey768()
	_ = dk
	cfg := &tls.Config{MinVersion: tls.VersionTLS10, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	_ = cfg
}
