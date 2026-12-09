package main

import (
	"encoding/json"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestConcurrentLoginCounts(t *testing.T) {
	stats := loginStats{started: time.Now().Add(-time.Minute), users: make(map[string]struct{})}
	var workers sync.WaitGroup
	for _, id := range []string{"0000000001", "0000000002", ""} {
		workers.Go(func() {
			for range 20 {
				stats.recordLogin(id)
			}
		})
	}
	workers.Wait()

	response := httptest.NewRecorder()
	stats.serveUptime(response, httptest.NewRequest("GET", "/uptime", nil))
	var report map[string]uint64
	if err := json.Unmarshal(response.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report["uptime_seconds"] < 60 || report["authenticated_users"] != 2 ||
		report["successful_auths"] != 40 || report["failed_auths"] != 20 {
		t.Fatalf("unexpected uptime report: %v", report)
	}
}
