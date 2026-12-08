package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"

	"github.com/certimate-go/certimate/pkg/plugin"
	"software.sslmate.com/src/go-pkcs12"
)

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	Username                 string `json:"username"`
	Password                 string `json:"password"`
	AllowInsecureConnections bool   `json:"allowInsecureConnections"`
}
type deployConfig struct {
	PFXPassword string `json:"pfxPassword"`
}

func deploy(ctx context.Context, client *http.Client, endpoint *url.URL, credentials accessConfig, options deployConfig, cert tls.Certificate, _ plugin.DeployPayload, _ *slog.Logger) error {
	if credentials.Password == "" {
		return errors.New("HP Embedded Web Server password is required")
	}
	if credentials.Username == "" {
		credentials.Username = "admin"
	}
	password := options.PFXPassword
	if password == "" {
		var secret [24]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return errors.New("could not generate PKCS#12 password")
		}
		password = hex.EncodeToString(secret[:])
	}

	caCerts := make([]*x509.Certificate, 0, len(cert.Certificate)-1)
	for _, raw := range cert.Certificate[1:] {
		ca, err := x509.ParseCertificate(raw)
		if err != nil {
			return errors.New("invalid issuer certificate")
		}
		caCerts = append(caCerts, ca)
	}
	pfx, err := pkcs12.Modern2023.Encode(cert.PrivateKey, cert.Leaf, caCerts, password)
	if err != nil {
		return errors.New("could not encode the PKCS#12 bundle")
	}

	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	header := make(textproto.MIMEHeader)
	header.Set("Content-Disposition", `form-data; name="certificate"; filename="certificate.pfx"`)
	header.Set("Content-Type", "application/x-pkcs12")
	part, err := form.CreatePart(header)
	if err != nil {
		return fmt.Errorf("create certificate form: %w", err)
	}
	if _, err := part.Write(pfx); err != nil {
		return fmt.Errorf("write certificate form: %w", err)
	}
	if err := form.WriteField("password", password); err != nil {
		return fmt.Errorf("write bundle password: %w", err)
	}
	if err := form.Close(); err != nil {
		return fmt.Errorf("close certificate form: %w", err)
	}

	address := endpoint.JoinPath("Security", "DeviceCertificates", "NewCertWithPassword", "Upload")
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address.String(), &body)
	if err != nil {
		return errors.New("could not create certificate upload request")
	}
	request.SetBasicAuth(credentials.Username, credentials.Password)
	request.Header.Set("Content-Type", form.FormDataContentType())
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("could not upload the certificate: %w", err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK, http.StatusCreated:
		return nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("certificate upload denied (HTTP %d). Check the credentials and HTTP Basic authentication support", response.StatusCode)
	default:
		return fmt.Errorf("printer rejected the certificate (HTTP %d)", response.StatusCode)
	}
}
