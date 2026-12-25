// Package notify sends notifications through Server酱 (ServerChan).
//
// The SendKey prefix picks the service, following the official SDK
// (serverchan-sdk >= 1.2.0):
//
//	scx-<uid>-<token>  Server酱 Max: POST https://<uid>.max.ft07.com/v1/send
//	                   with "Authorization: Bearer <key>"; success is HTTP 200
//	                   with a pushid.
//	sctp<uid>t<token>  Server酱³ (shutting down in 2027 Q1):
//	                   POST https://<uid>.push.ft07.com/send/<key>.send;
//	                   success is HTTP 200 with code == 0.
//
// Both take a JSON body with title / desp / short / tags.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"xmonitor/internal/provider"
)

// Message is one push.
type Message struct {
	Title string `json:"title"`
	Desp  string `json:"desp,omitempty"`
	Short string `json:"short,omitempty"`
	Tags  string `json:"tags,omitempty"`
}

// Error kinds for delivery.
var (
	ErrAuth      = errors.New("SendKey 无效或认证失败")
	ErrQuota     = errors.New("推送配额或频率受限")
	ErrTemporary = errors.New("临时失败")
	ErrBadConfig = errors.New("推送配置错误")
)

// SendError carries the classified failure.
type SendError struct {
	Kind   error
	Code   string
	Detail string
}

func (e *SendError) Error() string {
	s := e.Kind.Error()
	if e.Code != "" {
		s += " [" + e.Code + "]"
	}
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

func (e *SendError) Unwrap() error { return e.Kind }

// Service identifies which Server酱 product a key belongs to.
type Service string

const (
	ServiceMax Service = "max" // Server酱 Max
	ServiceSC3 Service = "sc3" // Server酱³
)

// Name is the user-facing product name.
func (s Service) Name() string {
	if s == ServiceMax {
		return "Server酱 Max"
	}
	return "Server酱³"
}

// Route is where and how a message is sent.
type Route struct {
	Service Service
	URL     string
	// Bearer is sent as "Authorization: Bearer"; empty when the key is in URL.
	Bearer string
}

var (
	maxKeyRe = regexp.MustCompile(`^scx-([1-9][0-9]{0,19})-(.+)$`)
	sc3KeyRe = regexp.MustCompile(`^sctp(\d+)t`)
)

// KeyService reports which product a SendKey belongs to, or an error that
// explains what is wrong with it. Max keys are case-sensitive.
func KeyService(sendKey string) (Service, error) {
	k := strings.TrimSpace(sendKey)
	switch {
	case strings.HasPrefix(k, "scx-"):
		if maxKeyRe.MatchString(k) {
			return ServiceMax, nil
		}
		return "", &SendError{Kind: ErrBadConfig, Detail: "Server酱 Max 的 SendKey 格式应为 scx-<数字UID>-<密钥>，注意区分大小写"}
	case sc3KeyRe.MatchString(k):
		return ServiceSC3, nil
	case strings.HasPrefix(k, "SCT"):
		return "", &SendError{Kind: ErrBadConfig, Detail: "这是 Server酱 Turbo 的 SendKey，本程序不支持；请改用 Server酱 Max（scx- 开头）"}
	}
	return "", &SendError{Kind: ErrBadConfig, Detail: "SendKey 应以 scx-（Server酱 Max）或 sctp<数字>t（Server酱³）开头"}
}

// apiBase validates an optional custom base URL and reports which service
// its host belongs to.
func apiBase(apiURL string) (*url.URL, Service, error) {
	u, err := url.Parse(apiURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, "", &SendError{Kind: ErrBadConfig, Detail: "API 地址必须是 https 地址"}
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case strings.HasSuffix(host, ".max.ft07.com"):
		return u, ServiceMax, nil
	case strings.HasSuffix(host, ".ft07.com"):
		return u, ServiceSC3, nil
	}
	return nil, "", &SendError{Kind: ErrBadConfig, Detail: "API 地址必须是 Server酱官方域名 (*.ft07.com)"}
}

// ValidateAPIURL checks an optional custom base URL on its own.
func ValidateAPIURL(apiURL string) error {
	apiURL = strings.TrimSpace(apiURL)
	if apiURL == "" {
		return nil
	}
	_, _, err := apiBase(apiURL)
	return err
}

// Resolve derives the route for a key. apiURL may override the base address
// (an official *.ft07.com host); it must match the key's service.
func Resolve(sendKey, apiURL string) (Route, error) {
	sendKey = strings.TrimSpace(sendKey)
	apiURL = strings.TrimSpace(apiURL)
	if sendKey == "" {
		return Route{}, &SendError{Kind: ErrBadConfig, Detail: "缺少 SendKey"}
	}
	svc, err := KeyService(sendKey)
	if err != nil {
		return Route{}, err
	}
	var base string
	if apiURL != "" {
		u, hostSvc, err := apiBase(apiURL)
		if err != nil {
			return Route{}, err
		}
		if hostSvc != svc {
			return Route{}, &SendError{Kind: ErrBadConfig, Detail: "API 地址属于 " + hostSvc.Name() + "，与 SendKey（" + svc.Name() + "）不匹配；一般留空即可"}
		}
		base = strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
	}
	if svc == ServiceMax {
		if base == "" {
			base = "https://" + maxKeyRe.FindStringSubmatch(sendKey)[1] + ".max.ft07.com"
		}
		return Route{Service: ServiceMax, URL: base + "/v1/send", Bearer: sendKey}, nil
	}
	if base == "" {
		base = "https://" + sc3KeyRe.FindStringSubmatch(sendKey)[1] + ".push.ft07.com"
	}
	return Route{Service: ServiceSC3, URL: base + "/send/" + url.PathEscape(sendKey) + ".send"}, nil
}

// Endpoint returns just the send URL for a key (see Resolve).
func Endpoint(sendKey, apiURL string) (string, error) {
	r, err := Resolve(sendKey, apiURL)
	return r.URL, err
}

// Mask hides a SendKey for display/logging.
func Mask(key string) string {
	key = strings.TrimSpace(key)
	if len(key) <= 10 {
		return "****"
	}
	return key[:6] + "…" + key[len(key)-4:]
}

// Redact removes key material from any string (URLs in errors, etc).
func Redact(s, key string) string {
	if key != "" {
		s = strings.ReplaceAll(s, key, Mask(key))
		s = strings.ReplaceAll(s, url.PathEscape(key), Mask(key))
	}
	s = maxKeyAnyRe.ReplaceAllString(s, "scx-****")
	return sendPathRe.ReplaceAllString(s, "/send/****.send")
}

var (
	sendPathRe  = regexp.MustCompile(`/send/[^/\s"]+\.send`)
	maxKeyAnyRe = regexp.MustCompile(`scx-[0-9]+-[A-Za-z0-9_-]+`)
)

// Client sends messages.
type Client struct {
	HTTP *http.Client
}

// Send delivers a message. It returns the upstream code for logging.
func (c *Client) Send(ctx context.Context, sendKey, apiURL string, m Message) (string, error) {
	rt, err := Resolve(sendKey, apiURL)
	if err != nil {
		return "", err
	}
	m.Title = truncate(m.Title, 100)
	m.Short = truncate(m.Short, 60)
	// Max rejects bodies over 32 KB (bytes, not characters).
	m.Desp = truncateBytes(m.Desp, 30000)
	body, _ := json.Marshal(m)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rt.URL, bytes.NewReader(body))
	if err != nil {
		return "", &SendError{Kind: ErrBadConfig, Detail: Redact(err.Error(), sendKey)}
	}
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("User-Agent", "xmonitor/1.0")
	if rt.Bearer != "" {
		req.Header.Set("Authorization", "Bearer "+rt.Bearer)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", &SendError{Kind: ErrTemporary, Detail: Redact(err.Error(), sendKey)}
	}
	defer resp.Body.Close()
	raw, _ := provider.ReadBody(resp.Body)
	var r struct {
		Code    json.RawMessage `json:"code"`
		Message string          `json:"message"`
		Msg     string          `json:"msg"`
		Error   string          `json:"error"`
		PushID  json.RawMessage `json:"pushid"`
	}
	_ = json.Unmarshal(raw, &r)
	code := strings.Trim(string(r.Code), `"`)
	msg := r.Message
	if msg == "" {
		msg = r.Msg
	}
	if msg == "" {
		msg = r.Error
	}
	msg = Redact(truncate(msg, 200), sendKey)
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return code, &SendError{Kind: ErrAuth, Code: fmt.Sprint(resp.StatusCode), Detail: joinDetail(code, msg)}
	case resp.StatusCode == 429:
		return code, &SendError{Kind: ErrQuota, Code: "429", Detail: joinDetail(code, msg)}
	case resp.StatusCode >= 500:
		return code, &SendError{Kind: ErrTemporary, Code: fmt.Sprint(resp.StatusCode), Detail: msg}
	case resp.StatusCode != 200:
		return code, &SendError{Kind: ErrBadConfig, Code: fmt.Sprint(resp.StatusCode), Detail: joinDetail(code, msg)}
	}
	if pid := strings.Trim(string(r.PushID), `"`); rt.Service == ServiceMax && pid != "" && pid != "null" && (code == "" || code == "0") {
		return "0", nil
	}
	if code == "0" {
		return code, nil
	}
	low := strings.ToLower(code + " " + msg)
	switch {
	case code == "":
		return code, &SendError{Kind: ErrTemporary, Detail: "响应无法解析"}
	case strings.Contains(low, "key") || strings.Contains(msg, "密钥") || strings.Contains(low, "auth"):
		return code, &SendError{Kind: ErrAuth, Code: code, Detail: msg}
	case strings.Contains(low, "limit") || strings.Contains(msg, "超过") || strings.Contains(msg, "频") || strings.Contains(low, "quota"):
		return code, &SendError{Kind: ErrQuota, Code: code, Detail: msg}
	}
	return code, &SendError{Kind: ErrTemporary, Code: code, Detail: msg}
}

// joinDetail puts a textual error code (Max uses e.g. "invalid_key") in
// front of the message so the user sees why.
func joinDetail(code, msg string) string {
	if code == "" || code == "0" || msg == code {
		return msg
	}
	if msg == "" {
		return code
	}
	return code + " " + msg
}

// truncateBytes cuts s to at most n bytes without splitting a character.
func truncateBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// EscapeMarkdown escapes characters that would turn user text into markup.
func EscapeMarkdown(s string) string {
	r := strings.NewReplacer(`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "<", "&lt;", ">", "&gt;", "#", `\#`, "|", `\|`)
	return r.Replace(s)
}

// Retryable reports whether an error warrants another attempt.
func Retryable(err error) bool {
	return errors.Is(err, ErrTemporary) || errors.Is(err, ErrQuota)
}

// Backoff returns the delay before attempt n (1-based).
func Backoff(n int) time.Duration {
	d := 15 * time.Second << min(n-1, 8)
	if d > time.Hour {
		d = time.Hour
	}
	return d
}
