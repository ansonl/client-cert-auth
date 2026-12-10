package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

type verifier struct {
	roots, intermediates *x509.CertPool
	frontend             string
	stats                loginStats
}

func newAuthHandler(roots, intermediates *x509.CertPool, frontend string) http.Handler {
	v := &verifier{
		roots: roots, intermediates: intermediates, frontend: frontend,
		stats: loginStats{started: time.Now(), users: make(map[string]struct{})},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /verify", v.verifyClient)
	mux.HandleFunc("/logout", logoutClient)
	mux.HandleFunc("GET /uptime", v.stats.serveUptime)
	return mux
}

func (v *verifier) verifyClient(w http.ResponseWriter, r *http.Request) {
	// Count every completed attempt once. A user counts only after session creation.
	var authenticatedDoDID string
	defer func() { v.stats.recordLogin(authenticatedDoDID) }()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Redirect(w, r, v.frontend+"/?authError=1", http.StatusSeeOther)
		return
	}

	certs := r.TLS.PeerCertificates
	intermediates := v.intermediates
	if len(certs) > 1 {
		intermediates = intermediates.Clone()
		for _, cert := range certs[1:] {
			intermediates.AddCert(cert)
		}
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots: v.roots, Intermediates: intermediates,
		KeyUsages:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CertificatePolicies: []x509.OID{pivAuthPolicy},
	})
	if err != nil {
		http.Redirect(w, r, v.frontend+"/?authError=2", http.StatusSeeOther)
		return
	}
	identity, ok := identityFromCAC(certs[0])
	if !ok {
		http.Redirect(w, r, v.frontend+"/?authError=2", http.StatusSeeOther)
		return
	}
	rawLoginToken, err := issueLoginToken(identity)
	if err != nil {
		log.Print("Could not store login token in Redis")
		http.Error(w, "Login temporarily unavailable", http.StatusServiceUnavailable)
		return
	}

	authenticatedDoDID = identity.pivID[:10] // The uptime counter counts each person across their CACs.
	http.Redirect(w, r, v.frontend+"/user.html#token="+url.QueryEscape(rawLoginToken), http.StatusSeeOther)
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// addCAFile returns the number of usable CAs and the number of entries encountered.
func addCAFile(pool *x509.CertPool, data []byte) (loaded, entries int) {
	add := func(der []byte) {
		cert, err := x509.ParseCertificate(der)
		if err == nil && cert.IsCA && (cert.KeyUsage == 0 || cert.KeyUsage&x509.KeyUsageCertSign != 0) {
			pool.AddCert(cert)
			loaded++
		}
	}

	// Count PEM boundaries separately because pem.Decode skips malformed blocks.
	text := bytes.TrimSpace(data)
	if len(data) > 0 && data[0] != 0x30 {
		entries = bytes.Count(text, []byte("\n-----BEGIN "))
		if bytes.HasPrefix(text, []byte("-----BEGIN ")) {
			entries++
		}
	}
	if entries > 0 {
		for {
			block, rest := pem.Decode(text)
			if block == nil {
				break
			}
			if block.Type == "CERTIFICATE" {
				add(block.Bytes)
			}
			text = rest
		}
		return loaded, entries
	}

	// A DER file can contain concatenated certificates. Use each ASN.1 length
	// to find the next entry even when the current certificate is malformed.
	for len(data) > 0 {
		entries++
		var entry asn1.RawValue
		rest, err := asn1.Unmarshal(data, &entry)
		if err != nil {
			break // A broken length leaves no reliable boundary for the next entry.
		}
		add(entry.FullBytes)
		data = rest
	}
	return loaded, entries
}

// loadPool accepts DER certificates (including the original .cer files) and PEM bundles.
func loadPool(dir string, optional bool) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	files, err := os.ReadDir(dir)
	if optional && errors.Is(err, os.ErrNotExist) {
		return pool, nil
	}
	if err != nil {
		return nil, err
	}
	count := 0
	for _, file := range files {
		if file.IsDir() || strings.HasPrefix(file.Name(), ".") {
			continue
		}
		path := filepath.Join(dir, file.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			log.Printf("Skipping unreadable CA file %s: %v", path, err)
			continue
		}
		loaded, entries := addCAFile(pool, data)
		if loaded == 0 || loaded < entries {
			log.Printf("Empty or unusable CA data in %s; loaded %d of %d entries", path, loaded, entries)
		}
		count += loaded
	}
	if count == 0 && !optional {
		return nil, fmt.Errorf("no trust anchors found in %s", dir)
	}
	return pool, nil
}

func configureClientTLS(config *tls.Config) {
	config.MinVersion = tls.VersionTLS12
	// Keep the issuer hint empty so clients can offer a leaf whose chain is
	// completed by the server's intermediate pool. verifyClient checks trust.
	config.ClientAuth = tls.RequestClientCert
}

func run() error {
	frontend := strings.TrimRight(envOrDefault("FRONTEND_URL", "https://navfit99.github.io"), "/")
	u, err := url.Parse(frontend)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return errors.New("FRONTEND_URL must be an HTTPS base URL without credentials, query, or fragment")
	}
	roots, err := loadPool(envOrDefault("CA_ROOT_DIR", "ca-roots"), false)
	if err != nil {
		return fmt.Errorf("load client roots: %w", err)
	}
	intermediates, err := loadPool(envOrDefault("CA_INTERMEDIATE_DIR", "ca-intermediates"), true)
	if err != nil {
		return fmt.Errorf("load client intermediates: %w", err)
	}

	certFile, keyFile := os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE")
	config := &tls.Config{}
	switch {
	case certFile == "" && keyFile == "":
		host := os.Getenv("AUTH_HOSTNAME")
		if host == "" {
			return errors.New("configure AUTH_HOSTNAME for ACME, or both TLS_CERT_FILE and TLS_KEY_FILE")
		}
		manager := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(host),
			Cache:      autocert.DirCache(envOrDefault("ACME_CACHE_DIR", "server-certs")),
		}
		config = manager.TLSConfig()
	case certFile == "" || keyFile == "":
		return errors.New("TLS_CERT_FILE and TLS_KEY_FILE must be configured together")
	}
	configureClientTLS(config)

	redisPool, err = createRedisPool(os.Getenv("REDIS_URL"))
	if err != nil {
		return err
	}
	defer redisPool.Close()

	// Go uses the shortest read or write timeout for the TLS handshake, including CAC selection.
	const authTimeout = 10 * time.Minute
	server := &http.Server{
		Addr:              net.JoinHostPort("", envOrDefault("PORT", "443")),
		Handler:           newAuthHandler(roots, intermediates, frontend),
		TLSConfig:         config,
		ReadHeaderTimeout: authTimeout,
		ReadTimeout:       authTimeout,
		WriteTimeout:      authTimeout,
		IdleTimeout:       authTimeout,
	}
	log.Printf("Listening for HTTPS on %s", server.Addr)
	return server.ListenAndServeTLS(certFile, keyFile)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
