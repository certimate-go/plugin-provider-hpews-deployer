package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"
)

func TestDeployCertificateAndHandleRejectedCredentials(t *testing.T) {
	payload := fixture(t)
	cert, err := tls.X509KeyPair([]byte(payload.CertificatePEM), []byte(payload.PrivateKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/Security/DeviceCertificates/NewCertWithPassword/Upload" || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		username, password, _ := r.BasicAuth()
		if username != "admin" || password != "correct" {
			http.Error(w, "a response that could echo credentials", http.StatusUnauthorized)
			return
		}
		file, _, err := r.FormFile("certificate")
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer file.Close()
		pfx, err := io.ReadAll(file)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		bundlePassword := r.FormValue("password")
		_, leaf, _, err := pkcs12.DecodeChain(pfx, bundlePassword)
		if len(bundlePassword) != 48 || err != nil || !bytes.Equal(leaf.Raw, cert.Leaf.Raw) {
			t.Error("upload did not contain a usable PKCS#12 bundle for the supplied certificate")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()
	for _, password := range []string{"incorrect", "correct"} {
		request := fixtureRequest(t, &payload, map[string]any{"serverUrl": server.URL, "password": password}, "{}")
		result, err := (&deployer{}).Process(t.Context(), request, nil)
		if password == "correct" {
			if err != nil || result == nil || result.Deploy == nil {
				t.Fatalf("deploy after retry: result %#v, error %v", result, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "echo") {
			t.Fatalf("expected safe HTTP status error, got %v", err)
		}
	}
}
