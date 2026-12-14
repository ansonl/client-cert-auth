package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"golang.org/x/crypto/cryptobyte"
	der "golang.org/x/crypto/cryptobyte/asn1"
)

func testUPNSAN(t *testing.T, upns ...string) pkix.Extension {
	t.Helper()
	b := cryptobyte.NewBuilder(nil)
	other := der.Tag(0).ContextSpecific().Constructed()
	b.AddASN1(der.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, upn := range upns {
			b.AddASN1(other, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(pivUPNOID)
				b.AddASN1(other, func(b *cryptobyte.Builder) {
					b.AddASN1(der.UTF8String, func(b *cryptobyte.Builder) { b.AddBytes([]byte(upn)) })
				})
			})
		}
	})
	value, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: subjectAltNameOID, Value: value}
}

func newTestCert(t *testing.T, issuer *tls.Certificate, name string, isCA bool, usages ...x509.ExtKeyUsage) *tls.Certificate {
	t.Helper()
	return newTestCertWithUPN(t, issuer, name, "0000000001123454@mil", isCA, usages...)
}

func newTestCertWithUPN(t *testing.T, issuer *tls.Certificate, name, upn string, isCA bool, usages ...x509.ExtKeyUsage) *tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		Subject:   pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: isCA,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages,
		Policies: []x509.OID{pivAuthPolicy},
	}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	} else {
		template.ExtraExtensions = []pkix.Extension{testUPNSAN(t, upn)}
	}
	parent, signer := template, priv
	if issuer != nil {
		parent, signer = issuer.Leaf, issuer.PrivateKey.(ed25519.PrivateKey)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

func TestLoadPoolKeepsUsableCAs(t *testing.T) {
	first := newTestCert(t, nil, "First CA", true).Leaf
	second := newTestCert(t, nil, "Second CA", true).Leaf
	leaf := newTestCert(t, nil, "End entity", false, x509.ExtKeyUsageClientAuth).Leaf
	want := x509.NewCertPool()
	want.AddCert(first)
	want.AddCert(second)

	asPEM := func(data []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data})
	}
	// The empty ASN.1 sequence is a complete DER element, but not an X.509 certificate.
	invalidDER := []byte{0x30, 0x00}
	invalidPEM := []byte("-----BEGIN CERTIFICATE-----\n!invalid base64!\n-----END CERTIFICATE-----\n")
	bundle := bytes.Join([][]byte{asPEM(first.Raw), invalidPEM, asPEM(invalidDER), asPEM(leaf.Raw), asPEM(second.Raw)}, nil)

	for _, tc := range []struct {
		name  string
		files map[string][]byte
	}{
		{"mixed PEM blocks", map[string][]byte{"cas.pem": bundle}},
		{"mixed DER files", map[string][]byte{
			"01.cer": first.Raw, "02.cer": invalidDER, "03.cer": leaf.Raw, "04.cer": second.Raw,
		}},
		{"concatenated DER", map[string][]byte{"cas.cer": bytes.Join([][]byte{first.Raw, invalidDER, second.Raw}, nil)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			for _, optional := range []bool{false, true} {
				got, err := loadPool(dir, optional)
				if err != nil {
					t.Fatalf("optional=%t: %v", optional, err)
				}
				if got == nil || !got.Equal(want) {
					t.Fatalf("optional=%t: expected exactly the two valid CAs", optional)
				}
			}
		})
	}
}

func TestLoadPoolWithoutUsableCAs(t *testing.T) {
	leaf := newTestCert(t, nil, "End entity", false, x509.ExtKeyUsageClientAuth).Leaf
	for _, tc := range []struct {
		name    string
		missing bool
		file    []byte
	}{
		{name: "missing", missing: true},
		{name: "empty"},
		{name: "corrupt", file: []byte("invalid certificate")},
		{name: "only an end entity", file: leaf.Raw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.missing {
				dir = filepath.Join(dir, "missing")
			}
			if tc.file != nil {
				if err := os.WriteFile(filepath.Join(dir, "candidate.cer"), tc.file, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := loadPool(dir, false); err == nil {
				t.Fatal("accepted a root directory without a usable CA")
			}
			got, err := loadPool(dir, true)
			if err != nil || got == nil || !got.Equal(x509.NewCertPool()) {
				t.Fatalf("expected an empty optional intermediate pool, got error %v", err)
			}
		})
	}
}

func TestVerifyOverTLS(t *testing.T) {
	root := newTestCert(t, nil, "Test root", true)
	local := newTestCert(t, root, "Local intermediate", true)
	peer := newTestCert(t, local, "Peer intermediate", true)
	const editor = "QA & Ops=Blue+1"
	clientCert := newTestCert(t, peer, editor, false, x509.ExtKeyUsageClientAuth)
	// Only the lower intermediate is supplied by the browser.
	clientCert.Certificate = append(clientCert.Certificate, peer.Leaf.Raw)
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.Leaf)
	intermediates.AddCert(local.Leaf)

	db := miniredis.RunT(t)
	pool, err := createRedisPool("redis://" + db.Addr())
	if err != nil {
		t.Fatal(err)
	}
	previous := redisPool
	redisPool = pool
	t.Cleanup(func() {
		pool.Close()
		redisPool = previous
	})
	const frontend = "https://frontend.test"
	srv := httptest.NewUnstartedServer(newAuthHandler(roots, intermediates, frontend))
	srv.TLS = &tls.Config{}
	configureClientTLS(srv.TLS)
	srv.StartTLS()
	defer srv.Close()

	get := func(t *testing.T, path string, cert *tls.Certificate) *http.Response {
		t.Helper()
		transport := srv.Client().Transport.(*http.Transport).Clone()
		if cert != nil {
			transport.TLSClientConfig.Certificates = []tls.Certificate{*cert}
		}
		client := &http.Client{
			Transport: transport, Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		t.Cleanup(transport.CloseIdleConnections)
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	var successes, failures, users int
	checkUptime := func(t *testing.T) {
		t.Helper()
		resp := get(t, "/uptime", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("unauthenticated /uptime returned %d", resp.StatusCode)
		}
		var stats map[string]*uint64
		if err := json.NewDecoder(resp.Body).Decode(&stats); err != nil {
			t.Fatalf("invalid uptime JSON: %v", err)
		}
		if len(stats) != 4 || stats["uptime_seconds"] == nil {
			t.Fatal("expected four integer fields including uptime_seconds")
		}
		for name, want := range map[string]int{
			"authenticated_users": users, "successful_auths": successes, "failed_auths": failures,
		} {
			if stats[name] == nil {
				t.Fatalf("uptime JSON is missing integer field %s", name)
			}
			if got := *stats[name]; got != uint64(want) {
				t.Fatalf("/uptime %s = %d, want %d", name, got, want)
			}
		}
	}
	checkUptime(t)
	checkUptime(t)

	renewed := newTestCert(t, local, "Leaf only", false, x509.ExtKeyUsageClientAuth)
	alternate := newTestCertWithUPN(t, local, editor, "0000000001123452@mil", false, x509.ExtKeyUsageClientAuth)
	otherUser := newTestCertWithUPN(t, local, editor, "0000000002123454@mil", false, x509.ExtKeyUsageClientAuth)
	for _, tc := range []struct {
		name      string
		cert      *tls.Certificate
		wantID    string
		wantUsers int
	}{
		{"accepted chain issues Java-compatible token", clientCert, "0000000001", 1},
		{"renewal with same DoD ID and new name", renewed, "0000000001", 1},
		{"second affiliation has the same DoD ID", alternate, "0000000001", 1},
		{"different DoD ID with same common name", otherUser, "0000000002", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := get(t, "/verify", tc.cert)
			location, err := resp.Location()
			if resp.StatusCode != http.StatusSeeOther || err != nil || location.Host != "frontend.test" || location.Path != "/user.html" {
				t.Fatalf("unexpected login callback (status %d)", resp.StatusCode)
			}
			params, err := url.ParseQuery(location.Fragment)
			if err != nil || location.RawQuery != "" || len(params) != 1 || len(params["token"]) != 1 {
				t.Fatal("expected a token-only fragment")
			}
			rawLoginToken := params.Get("token")
			sealed, err := db.Get(sessionKey(rawLoginToken))
			if rawLoginToken == "" || err != nil {
				t.Fatal("callback token did not resolve to the certificate identity")
			}
			checkStoredIdentity(t, rawLoginToken, sealed, cacIdentity{dodID: tc.wantID, commonName: tc.cert.Leaf.Subject.CommonName})
			successes++
			users = tc.wantUsers
			checkUptime(t)
		})
	}

	untrusted := newTestCert(t, nil, "Other CA", true)
	for _, tc := range []struct {
		name      string
		cert      *tls.Certificate
		authError string
	}{
		{"missing client certificate", nil, "1"},
		{"untrusted issuer", newTestCert(t, untrusted, "Other user", false, x509.ExtKeyUsageClientAuth), "2"},
		{"server-only EKU", newTestCert(t, root, "Server only", false, x509.ExtKeyUsageServerAuth), "2"},
		{"CA certificate", local, "2"},
		{"blank editor name", newTestCert(t, root, "  ", false, x509.ExtKeyUsageClientAuth), "2"},
		{"conflicting DoD ID", newTestCert(t, root, "TEST.0000000002", false, x509.ExtKeyUsageClientAuth), "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keysBefore := len(db.Keys())
			resp := get(t, "/verify", tc.cert)
			if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != frontend+"/?authError="+tc.authError {
				t.Fatalf("unexpected error callback: status %d, location %s", resp.StatusCode, resp.Header.Get("Location"))
			}
			if len(db.Keys()) != keysBefore {
				t.Fatal("invalid certificate created a token set")
			}
			failures++
			checkUptime(t)
		})
	}
	t.Run("Redis unavailable", func(t *testing.T) {
		db.SetError("ERR unavailable")
		resp := get(t, "/verify", clientCert)
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Location") != "" {
			t.Fatalf("unexpected login response on storage failure: %d", resp.StatusCode)
		}
		failures++
		checkUptime(t)
	})
	checkUptime(t)
}

func TestCACIdentity(t *testing.T) {
	const upn = "0000000001123454@mil"
	for _, tc := range []struct {
		name   string
		upns   []string
		wantID string
	}{
		{"valid with DoD ID in common name", []string{upn}, "0000000001"},
		{"other persona", []string{"0000000001123452@mil"}, "0000000001"},
		{"missing", nil, ""},
		{"duplicate", []string{upn, upn}, ""},
		{"two personas in a single cert", []string{upn, "0000000001123452@mil"}, ""},
		{"different identities", []string{upn, "0000000002123454@mil"}, ""},
		{"wrong realm", []string{"0000000001123454@example.test"}, ""},
		{"wrong length", []string{"0000000001@mil"}, ""},
		{"nonnumeric", []string{"A000000001123454@mil"}, ""},
		{"nonnumeric affiliation", []string{"000000000112345A@mil"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{Subject: pkix.Name{CommonName: "TEST.0000000001"}, Policies: []x509.OID{pivAuthPolicy}, Extensions: []pkix.Extension{testUPNSAN(t, tc.upns...)}}
			got, ok := identityFromCAC(cert)
			if ok != (tc.wantID != "") || got.dodID != tc.wantID {
				t.Fatalf("DoD ID = %q, ok = %v", got.dodID, ok)
			}
			cert.Policies = nil
			if _, ok = identityFromCAC(cert); ok {
				t.Fatal("accepted a certificate without the PIV authentication policy")
			}
		})
	}
}
