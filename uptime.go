package main

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

type loginStats struct {
	started   time.Time
	mu        sync.Mutex
	users     map[string]struct{} // Distinct verified DoD IDs since startup.
	successes uint64
	failures  uint64
}

func (s *loginStats) recordLogin(authenticatedID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if authenticatedID == "" {
		s.failures++
		return
	}
	s.users[authenticatedID] = struct{}{}
	s.successes++
}

func (s *loginStats) serveUptime(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	report := map[string]uint64{
		"uptime_seconds":      uint64(time.Since(s.started) / time.Second),
		"authenticated_users": uint64(len(s.users)),
		"successful_auths":    s.successes,
		"failed_auths":        s.failures,
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(report)
}
