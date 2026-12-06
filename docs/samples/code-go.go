package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

func main() {
	_, _ = rsa.GenerateKey(rand.Reader, 1024)
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = sha1.Sum([]byte("x"))
	_, _ = mlkem.GenerateKey768()
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
}
