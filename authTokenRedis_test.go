package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gomodule/redigo/redis"
)

func TestRedisLoginAndLogout(t *testing.T) {
	server := miniredis.RunT(t)
	server.RequireUserAuth("app", "test-password")
	pool, err := createRedisPool("redis://app:test-password@" + server.Addr() + "/2")
	if err != nil {
		t.Fatal(err)
	}
	old := redisPool
	redisPool = pool
	t.Cleanup(func() {
		pool.Close()
		redisPool = old
	})
	editor := cacIdentity{pivID: "0000000001123454", commonName: "TEST.EDITOR"}
	rawLoginToken, err := issueLoginToken(editor)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile("^[A-Z2-7]+$").MatchString(rawLoginToken) {
		t.Fatal("login token must use the standard base32 alphabet")
	}
	// Match the independent Java server lookup on the same database.
	digest := sha256.Sum256([]byte(rawLoginToken))
	key := "session:v2:" + base64.StdEncoding.EncodeToString(digest[:])
	conn := pool.Get()
	defer conn.Close()
	sealed, err := redis.String(conn.Do("GET", key))
	if err != nil {
		t.Fatal(err)
	}
	checkStoredIdentity(t, rawLoginToken, sealed, editor)
	if got := server.DB(2).TTL(key); got != 12*time.Hour {
		t.Fatalf("session TTL = %v, want 12h", got)
	}
	if server.DB(0).Exists(key) || !server.DB(2).Exists(key) {
		t.Fatal("session stored in wrong database")
	}

	logout := func(rawLoginToken string) int {
		req := httptest.NewRequest(http.MethodPost, "/logout", nil)
		if rawLoginToken != "" {
			req.Header.Set("Authorization", "Bearer "+rawLoginToken)
		}
		rec := httptest.NewRecorder()
		logoutClient(rec, req)
		return rec.Code
	}
	if got := logout(""); got != http.StatusUnauthorized {
		t.Fatalf("logout without bearer returned %d", got)
	}
	if got := logout("expired-token"); got != http.StatusNoContent || !server.DB(2).Exists(key) {
		t.Fatalf("expired-token logout status %d, existing sessions should survive", got)
	}
	otherToken, err := issueLoginToken(editor)
	if err != nil {
		t.Fatal(err)
	}
	if got := logout(rawLoginToken); got != http.StatusNoContent || server.DB(2).Exists(key) || !server.DB(2).Exists(sessionKey(otherToken)) {
		t.Fatalf("logout status %d, only the supplied session should be revoked", got)
	}
	server.FastForward(12*time.Hour - time.Second)
	if !server.DB(2).Exists(sessionKey(otherToken)) {
		t.Fatal("the other session expired before 12 hours")
	}
	server.FastForward(time.Second)
	if server.DB(2).Exists(sessionKey(otherToken)) {
		t.Fatal("the other session must expire after 12 hours")
	}
	server.SetError("ERR unavailable")
	if got := logout(rawLoginToken); got != http.StatusServiceUnavailable {
		t.Fatalf("Redis failure returned logout status %d", got)
	}
	if rawLoginToken, err := issueLoginToken(editor); rawLoginToken != "" || err == nil {
		t.Fatal("issued token while Redis was unavailable")
	}
}

func checkStoredIdentity(t *testing.T, token, encoded string, want cacIdentity) {
	t.Helper()
	sealed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := sessionCipher(token)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, nil, sealed, []byte(sessionKey(token)))
	if err != nil {
		t.Fatal(err)
	}
	var identity map[string]string
	if err = json.Unmarshal(plain, &identity); err != nil || len(identity) != 2 || identity["pivId"] != want.pivID || identity["commonName"] != want.commonName {
		t.Fatal("session did not recover the verified identity")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err = aead.Open(nil, nil, sealed, []byte(sessionKey(token))); err == nil {
		t.Fatal("accepted an altered identity")
	}
}

func TestRedisTLSVerifiesServer(t *testing.T) {
	certSource := httptest.NewTLSServer(http.NotFoundHandler())
	defer certSource.Close()
	server, err := miniredis.RunTLS(certSource.TLS)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_, err = createRedisPool("rediss://" + server.Addr())
	var unknownCA x509.UnknownAuthorityError
	if !errors.As(err, &unknownCA) {
		t.Fatalf("expected TLS certificate verification failure, got %v", err)
	}
}

func TestMalformedRedisURLRedactsCredentials(t *testing.T) {
	_, err := createRedisPool("rediss://app:private-password@localhost:bad-port")
	if err == nil || strings.Contains(err.Error(), "private-password") {
		t.Fatal("expected an error without credentials")
	}
}
