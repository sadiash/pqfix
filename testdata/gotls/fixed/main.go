package main

import (
	"crypto/tls"
	"log"
	"net/http"
)

func main() {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}
	srv := &http.Server{Addr: ":443", TLSConfig: cfg}
	log.Fatal(srv.ListenAndServeTLS("cert.pem", "key.pem"))
}
