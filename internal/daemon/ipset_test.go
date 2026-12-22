package daemon

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"adguard-shield/internal/config"
	"adguard-shield/internal/syslog"
)

func TestQueryLogRequestParameters(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query()
		_, _ = w.Write([]byte(`{"data":[],"oldest":""}`))
	}))
	defer srv.Close()
	d, _ := newTestDaemon(t, &config.Config{AdGuardURL: srv.URL, APIQueryLimit: 500})
	if _, err := d.fetchQueryLogPage(context.Background(), "2026-12-22T10:00:00Z"); err != nil {
		t.Fatal(err)
	}
	// response_status ist seit AdGuard Home 1.0.0 gestrichen.
	if len(got) != 2 || got.Get("limit") != "500" || got.Get("older_than") != "2026-12-22T10:00:00Z" {
		t.Fatalf("unexpected parameters: %v", got)
	}
}

func TestCheckSetUsageWarnsFrom80Percent(t *testing.T) {
	d, ex := newTestDaemon(t, &config.Config{})
	var log bytes.Buffer
	d.Logger = syslog.New(&log, "INFO")
	ex.outputs = map[string]string{
		"ipset list -t adguard_shield_v4": "Header: family inet maxelem 100 timeout 0\nNumber of entries: 80\n",
		"ipset list -t adguard_shield_v6": "Header: family inet6 maxelem 100 timeout 0\nNumber of entries: 79\n",
	}
	if err := d.checkSetUsage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if out := log.String(); !strings.Contains(out, "adguard_shield_v4 ist zu 80% belegt (80 von 100") || strings.Contains(out, "adguard_shield_v6") {
		t.Fatalf("unexpected log: %s", out)
	}
}

func TestBanLogsFirewallError(t *testing.T) {
	d, ex := newTestDaemon(t, &config.Config{})
	var log bytes.Buffer
	d.Logger = syslog.New(&log, "INFO")
	ex.addErr = errors.New("ipset: exit status 1: Hash is full, cannot add more elements")
	if err := d.Ban(context.Background(), BanRequest{IP: "203.0.113.9", Reason: "manual", Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	if out := log.String(); !strings.Contains(out, "203.0.113.9 ist gespeichert, aber nicht in der Firewall aktiv") || !strings.Contains(out, "Hash is full") {
		t.Fatalf("unexpected log: %s", out)
	}
}
