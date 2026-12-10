package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/gomodule/redigo/redis"
)

var redisPool *redis.Pool

const sessionLifetime = 12 * time.Hour

// The Java API derives this same key from the browser's bearer token.
func sessionKey(rawLoginToken string) string {
	digest := sha256.Sum256([]byte(rawLoginToken))
	return "session:v2:" + base64.StdEncoding.EncodeToString(digest[:])
}

// The browser supplies the bearer token to Java to open this identity.
// Only the lookup digest and the sealed identity are stored in Redis.
func sessionCipher(rawLoginToken string) (cipher.AEAD, error) {
	mac := hmac.New(sha256.New, []byte(rawLoginToken))
	mac.Write([]byte("navfit99/session-identity/v2"))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// issueLoginToken returns the editor's session secret. Each NAVFIT file has its own UUID.
func issueLoginToken(identity cacIdentity) (string, error) {
	rawLoginToken := rand.Text()
	aead, err := sessionCipher(rawLoginToken)
	if err != nil {
		return "", err
	}
	identityJSON, err := json.Marshal(map[string]string{"pivId": identity.pivID, "commonName": identity.commonName})
	if err != nil {
		return "", err
	}
	key := sessionKey(rawLoginToken)
	sealed := aead.Seal(nil, nil, identityJSON, []byte(key))
	conn := redisPool.Get()
	defer conn.Close()
	_, err = redis.String(conn.Do("SET", key, base64.StdEncoding.EncodeToString(sealed), "EX", int(sessionLifetime/time.Second), "NX"))
	if err == redis.ErrNil {
		return "", errors.New("session already exists")
	}
	if err != nil {
		return "", err
	}
	return rawLoginToken, nil
}

func revokeSession(rawLoginToken string) error {
	conn := redisPool.Get()
	defer conn.Close()
	_, err := conn.Do("DEL", sessionKey(rawLoginToken))
	return err
}

func createRedisPool(rawURL string) (*redis.Pool, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Hostname() == "" {
		// url.Parse errors can contain the entire URL, including its password.
		return nil, errors.New("REDIS_URL must be a redis:// or rediss:// URL with a hostname")
	}
	const timeout = 60 * time.Second
	pool := &redis.Pool{
		MaxActive:   10,
		MaxIdle:     2,
		IdleTimeout: 10 * time.Minute,
		Dial: func() (redis.Conn, error) {
			return redis.DialURL(rawURL,
				redis.DialConnectTimeout(timeout),
				redis.DialTLSHandshakeTimeout(timeout),
				redis.DialReadTimeout(timeout),
				redis.DialWriteTimeout(timeout),
			)
		},
		TestOnBorrow: func(c redis.Conn, lastUsed time.Time) error {
			if time.Since(lastUsed) < 30*time.Second {
				return nil
			}
			_, err := c.Do("PING")
			return err
		},
	}
	conn := pool.Get()
	_, err = conn.Do("PING")
	conn.Close()
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("Redis startup check failed: %w", err)
	}
	return pool, nil
}
