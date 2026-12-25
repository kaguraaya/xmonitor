package notify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEndpoint(t *testing.T) {
	ep, err := Endpoint("sctp12345tABCDEF", "")
	if err != nil || ep != "https://12345.push.ft07.com/send/sctp12345tABCDEF.send" {
		t.Fatalf("%s %v", ep, err)
	}
	if _, err := Endpoint("SCT12345abc", ""); err == nil || !strings.Contains(err.Error(), "Turbo") {
		t.Fatalf("turbo key should be rejected with hint: %v", err)
	}
	if _, err := Endpoint("sctp1t", "https://evil.example.com"); err == nil {
		t.Fatal("non-official host accepted")
	}
	ep, _ = Endpoint("sctp9tX", "https://9.push.ft07.com/")
	if ep != "https://9.push.ft07.com/send/sctp9tX.send" {
		t.Fatal(ep)
	}
}

func TestResolveMax(t *testing.T) {
	key := "scx-4242-AbCdEfGhIjKlMnOpQrStUvWx"
	rt, err := Resolve("  "+key+" ", "")
	if err != nil || rt.Service != ServiceMax || rt.URL != "https://4242.max.ft07.com/v1/send" || rt.Bearer != key {
		t.Fatalf("%+v %v", rt, err)
	}
	if strings.Contains(rt.URL, "AbCd") {
		t.Fatal("Max key must travel in the header, not the URL")
	}
	rt, err = Resolve(key, "https://4242.max.ft07.com/")
	if err != nil || rt.URL != "https://4242.max.ft07.com/v1/send" {
		t.Fatalf("custom base: %+v %v", rt, err)
	}
	for _, bad := range []string{"scx-0123-abc", "scx--abc", "scx-12-", "SCX-12-abc"} {
		if _, err := Resolve(bad, ""); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// Host and key must belong to the same service.
	if _, err := Resolve(key, "https://4242.push.ft07.com"); err == nil {
		t.Error("Max key with SC3 host accepted")
	}
	if _, err := Resolve("sctp1tX", "https://1.max.ft07.com"); err == nil {
		t.Error("SC3 key with Max host accepted")
	}
	if err := ValidateAPIURL("https://1.max.ft07.com"); err != nil {
		t.Error(err)
	}
	if err := ValidateAPIURL("http://1.max.ft07.com"); err == nil {
		t.Error("plain http accepted")
	}
}

func TestTruncateBytes(t *testing.T) {
	s := strings.Repeat("帖", 20000) // 60000 bytes
	out := truncateBytes(s, 30000)
	if len(out) > 30000 || !utf8.ValidString(out) || !strings.HasSuffix(out, "…") {
		t.Fatalf("len %d valid %v", len(out), utf8.ValidString(out))
	}
	if truncateBytes("short", 30000) != "short" {
		t.Fatal("short text changed")
	}
}

func TestRedact(t *testing.T) {
	key := "sctp12345tSECRETSECRET"
	s := Redact(`Post "https://12345.push.ft07.com/send/`+key+`.send": dial tcp`, key)
	if strings.Contains(s, "SECRETSECRET") {
		t.Fatalf("key leaked: %s", s)
	}
	if s := Redact("bad key scx-7-TOPSECRETvalue123 rejected", ""); strings.Contains(s, "TOPSECRET") {
		t.Fatalf("Max key leaked: %s", s)
	}
}

type rt struct{ to *url.URL }

func (r rt) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme, req.URL.Host = r.to.Scheme, r.to.Host
	return http.DefaultTransport.RoundTrip(req)
}

func TestSendClassification(t *testing.T) {
	cases := []struct {
		status int
		body   string
		kind   error
	}{
		{200, `{"code":0,"message":"","data":{}}`, nil},
		{200, `{"code":40001,"message":"bad sendkey"}`, ErrAuth},
		{200, `{"code":40029,"message":"超过当日发送上限"}`, ErrQuota},
		{500, ``, ErrTemporary},
		{429, ``, ErrQuota},
		{200, `garbage`, ErrTemporary},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Content-Type") == "" || r.Method != http.MethodPost {
				t.Error("expected JSON POST")
			}
			w.WriteHeader(c.status)
			w.Write([]byte(c.body))
		}))
		u, _ := url.Parse(srv.URL)
		cl := &Client{HTTP: &http.Client{Transport: rt{u}}}
		_, err := cl.Send(context.Background(), "sctp1tKEYKEYKEY", "", Message{Title: "t"})
		if c.kind == nil && err != nil || c.kind != nil && !errors.Is(err, c.kind) {
			t.Errorf("status %d body %s: got %v want %v", c.status, c.body, err, c.kind)
		}
		srv.Close()
	}
}

func TestSendMax(t *testing.T) {
	const key = "scx-77-KeyKeyKeyKeyKeyKeyKeyKey"
	cases := []struct {
		status int
		body   string
		kind   error
	}{
		{200, `{"pushid":"401","message_id":"401"}`, nil},
		{401, `{"code":"invalid_key","message":"invalid_key"}`, ErrAuth},
		{403, `{"code":"host_mismatch"}`, ErrAuth},
		{429, `{"error":"too_many_requests","scope":"sendkey"}`, ErrQuota},
		{400, `{"code":"invalid_body"}`, ErrBadConfig},
		{502, ``, ErrTemporary},
		{200, `{}`, ErrTemporary},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/send" || r.Method != http.MethodPost {
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			}
			if r.Header.Get("Authorization") != "Bearer "+key {
				t.Error("missing bearer auth")
			}
			if strings.Contains(r.URL.String(), "KeyKey") {
				t.Error("key in URL")
			}
			w.WriteHeader(c.status)
			w.Write([]byte(c.body))
		}))
		u, _ := url.Parse(srv.URL)
		cl := &Client{HTTP: &http.Client{Transport: rt{u}}}
		_, err := cl.Send(context.Background(), key, "", Message{Title: "t", Desp: "d"})
		if c.kind == nil && err != nil || c.kind != nil && !errors.Is(err, c.kind) {
			t.Errorf("status %d body %s: got %v want %v", c.status, c.body, err, c.kind)
		}
		if err != nil && strings.Contains(err.Error(), "KeyKey") {
			t.Errorf("key leaked in error: %v", err)
		}
		srv.Close()
	}
}
