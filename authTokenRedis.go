package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
	return "session:" + base64.StdEncoding.EncodeToString(digest[:])
}

var createSession = redis.NewScript(1, `
if redis.call("EXISTS", KEYS[1]) ~= 0 then return 0 end
redis.call("HSET", KEYS[1], "dodId", ARGV[1], "commonName", ARGV[2])
redis.call("EXPIRE", KEYS[1], ARGV[3])
return 1`)

// issueLoginToken returns the editor's session secret. Each NAVFIT file has its own UUID.
func issueLoginToken(identity cacIdentity) (string, error) {
	rawLoginToken := rand.Text()
	conn := redisPool.Get()
	defer conn.Close()
	created, err := redis.Bool(createSession.Do(conn, sessionKey(rawLoginToken), identity.dodID, identity.commonName, int(sessionLifetime/time.Second)))
	if err != nil {
		return "", err
	}
	if !created {
		return "", errors.New("session already exists")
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
