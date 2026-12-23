// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
// Package egress provides keyless socket clients and an explicit continue-and-report policy.
package egress

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/superbiche/caviar/internal/socketservice"
	"github.com/superbiche/caviar/internal/wire"
	"github.com/superbiche/caviar/redact"
)

type Identity struct {
	Release string `json:"release"`
	Rules   string `json:"rules"`
	Source  string `json:"source"`
	Corpus  string `json:"corpus"`
}
type RuleProfile struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}
type KeyScope struct {
	Domain string `json:"domain"`
	Epoch  string `json:"epoch"`
}
type Finding struct {
	Rule        string `json:"rule"`
	Fingerprint string `json:"fingerprint"`
	Count       int    `json:"count"`
}
type Result struct {
	Content         any
	Hits            []redact.Hit
	Findings        []Finding
	FindingsOmitted int
	Identity        Identity
	RuleProfile     RuleProfile
	KeyScope        KeyScope
}
type Error struct{ Code string }

func (e *Error) Error() string  { return e.Code }
func failure(code string) error { return &Error{code} }

var tokenPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var rulePattern = regexp.MustCompile(`^[a-z0-9-]{1,80}$`)
var fingerprintPattern = regexp.MustCompile(`^hmac-sha256:v1:[0-9a-f]{64}$`)
var namePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var remoteCodes = map[string]bool{"key_missing": true, "key_invalid": true, "unavailable": true, "artifact": true, "rules_mismatch": true, "busy": true, "deadline": true, "worker_failure": true, "core_failure": true, "protocol": true, "request_too_large": true, "response_too_large": true, "unsupported_value": true}

const profile = "egress-socket-1"
const requestCap = 2 << 20
const replyCap = 8 << 20

// MaxValueBytes is a conservative maximum JSON-encoded value size including envelope headroom.
func MaxValueBytes() int               { return requestCap - 256 }
func ExpectedIdentity() Identity       { return packagedIdentity }
func ExpectedRuleProfile() RuleProfile { return selectedProfile() }
func selectedProfile() RuleProfile {
	return RuleProfile{"full-1", redact.FullProfileDigest(packagedIdentity.Source)}
}
func object(value any) map[string]any {
	data, _ := json.Marshal(value)
	result, _ := wire.Decode(data)
	return result.(map[string]any)
}
func exact(value map[string]any, fields ...string) bool {
	if len(value) != len(fields) {
		return false
	}
	for _, f := range fields {
		if _, ok := value[f]; !ok {
			return false
		}
	}
	return true
}
func number(value any) (int, error) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, failure("protocol")
	}
	i, e := n.Int64()
	if e != nil || i < 0 || i > requestCap {
		return 0, failure("protocol")
	}
	return int(i), nil
}

// Client owns a connection, never a service or key. Calls are serial and never replayed.
type Client struct {
	path                   string
	timeout                time.Duration
	call                   sync.Mutex
	state                  sync.Mutex
	conn                   *net.UnixConn
	closed                 bool
	connection, generation string
	sequence               uint64
	scope                  KeyScope
	ruleProfile            RuleProfile
}

func NewClient(path string, timeout time.Duration) (*Client, error) {
	if timeout <= 0 || timeout > 8*time.Second {
		return nil, failure("invalid_timeout")
	}
	if path == "" {
		base, ok := os.LookupEnv("XDG_RUNTIME_DIR")
		if !ok {
			base = "/run/user/" + strconv.Itoa(os.Geteuid())
		}
		if base == "" {
			return nil, failure("invalid_socket_path")
		}
		path = filepath.Join(base, "caviar/egress.sock")
	}
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) || len(path) >= 108 || filepath.Clean(path) != path {
		return nil, failure("invalid_socket_path")
	}
	return &Client{path: path, timeout: timeout, ruleProfile: selectedProfile()}, nil
}

// NewProfileClient selects explicit coverage without changing legacy full-1 defaults.
func NewProfileClient(path string, timeout time.Duration, name string) (*Client, error) {
	digest, err := redact.ProfileDigest(name, packagedIdentity.Source)
	if err != nil {
		return nil, failure("rules_mismatch")
	}
	c, err := NewClient(path, timeout)
	if err != nil {
		return nil, err
	}
	c.ruleProfile = RuleProfile{name, digest}
	return c, nil
}

func endpoint(path string) error {
	current := "/"
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		current = filepath.Join(current, part)
		info, e := os.Lstat(current)
		if e != nil {
			return failure("unavailable")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return failure("invalid_socket_path")
		}
	}
	parent, e := os.Stat(filepath.Dir(path))
	if e != nil {
		return failure("unavailable")
	}
	info, e := os.Lstat(path)
	if e != nil {
		return failure("unavailable")
	}
	// SameUser checks SO_PEERCRED after connect; directory/file ownership must also match.
	if parent.Mode().Perm() != 0700 || info.Mode().Perm() != 0600 || info.Mode()&os.ModeSocket == 0 || !owned(parent) || !owned(info) {
		return failure("invalid_socket_path")
	}
	return nil
}
func (c *Client) Close() error {
	c.state.Lock()
	defer c.state.Unlock()
	c.closed = true
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	return nil
}
func (c *Client) exchange(conn *net.UnixConn, value map[string]any, cap uint64) (map[string]any, error) {
	if err := wire.WriteFrame(conn, value, requestCap); err != nil {
		return nil, err
	}
	return wire.ReadFrame(conn, cap)
}

// expired reports that the time of a call is over. Whatever waits with the
// deadline of ctx, a dial or a connection, can time out an instant before ctx
// says so.
func expired(ctx context.Context) bool {
	cutoff, ok := ctx.Deadline()
	return ctx.Err() != nil || ok && !time.Now().Before(cutoff)
}
func (c *Client) connect(ctx context.Context) (*net.UnixConn, error) {
	if e := endpoint(c.path); e != nil {
		return nil, e
	}
	raw, e := (&net.Dialer{}).DialContext(ctx, "unix", c.path)
	if e != nil && expired(ctx) {
		return nil, failure("deadline")
	}
	if e != nil {
		return nil, failure("unavailable")
	}
	conn := raw.(*net.UnixConn)
	if !socketservice.SameUser(conn) {
		_ = conn.Close()
		return nil, failure("unavailable")
	}
	c.state.Lock()
	if c.closed {
		c.state.Unlock()
		_ = conn.Close()
		return nil, failure("closed")
	}
	c.conn = conn
	c.state.Unlock()
	var bytes [16]byte
	if _, e = rand.Read(bytes[:]); e != nil {
		return nil, failure("artifact")
	}
	c.connection = hex.EncodeToString(bytes[:])
	c.sequence = 0
	return conn, nil
}
func (c *Client) request(ctx context.Context, mode string, value any) (result Result, err error) {
	if !c.call.TryLock() {
		return result, failure("busy")
	}
	defer c.call.Unlock()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	if mode == "health" {
		var healthCancel context.CancelFunc
		ctx, healthCancel = context.WithTimeout(ctx, 3*time.Second)
		defer healthCancel()
	}
	if expired(ctx) {
		return result, failure("deadline")
	}
	if mode == "text" {
		if _, ok := value.(string); !ok {
			return result, failure("unsupported_value")
		}
	}
	// Snapshot only the contract's JSON domain; no MarshalJSON or caller callbacks.
	snapshot, e := snapshotValue(value, 0, new(int), ctx)
	if e != nil {
		return result, e
	}
	c.state.Lock()
	closed, conn := c.closed, c.conn
	c.state.Unlock()
	if closed {
		return result, failure("closed")
	}
	initialized := conn != nil
	if conn == nil {
		conn, err = c.connect(ctx)
		if err != nil {
			return result, err
		}
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stopped := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopped()
	defer func() {
		if err != nil {
			_ = conn.Close()
			c.state.Lock()
			if c.conn == conn {
				c.conn = nil
			}
			closed := c.closed
			c.state.Unlock()
			if closed {
				err = failure("closed")
			} else if expired(ctx) {
				err = failure("deadline")
			} else {
				var ce *Error
				if !errors.As(err, &ce) {
					if initialized {
						err = failure("worker_failure")
					} else {
						err = failure("unavailable")
					}
				}
			}
		}
	}()
	if !initialized {
		ready, e := c.exchange(conn, map[string]any{"kind": "init", "profile": profile, "connection": c.connection, "identity": object(ExpectedIdentity()), "rule_profile": object(c.ruleProfile)}, 16384)
		if e != nil {
			return result, e
		}
		if exact(ready, "kind", "profile", "connection", "code") && ready["kind"] == "error" && ready["profile"] == profile && ready["connection"] == c.connection {
			return result, remoteError(ready)
		}
		generation, ok := ready["generation"].(string)
		if !exact(ready, "kind", "profile", "connection", "generation", "identity", "rule_profile", "key_scope") || ready["kind"] != "ready" || ready["profile"] != profile || ready["connection"] != c.connection || !ok || !tokenPattern.MatchString(generation) {
			return result, failure("protocol")
		}
		if !reflect.DeepEqual(ready["identity"], object(ExpectedIdentity())) || !reflect.DeepEqual(ready["rule_profile"], object(c.ruleProfile)) {
			return result, failure("rules_mismatch")
		}
		scope, ok := ready["key_scope"].(map[string]any)
		if !ok || !exact(scope, "domain", "epoch") {
			return result, failure("protocol")
		}
		domain, dok := scope["domain"].(string)
		epoch, eok := scope["epoch"].(string)
		if !dok || !eok || !namePattern.MatchString(domain) || !namePattern.MatchString(epoch) {
			return result, failure("protocol")
		}
		c.generation = generation
		c.scope = KeyScope{domain, epoch}
		initialized = true
	}
	c.sequence++
	if c.sequence == 0 {
		return result, failure("protocol")
	}
	budget := time.Until(deadline).Milliseconds()
	if budget < 1 {
		return result, failure("deadline")
	}
	if budget > 7500 {
		budget = 7500
	}
	id := strconv.FormatUint(c.sequence, 10)
	request := map[string]any{"kind": "filter", "connection": c.connection, "generation": c.generation, "id": id, "budget_ms": budget, "mode": mode, mode: snapshot}
	if mode == "health" {
		delete(request, "mode")
		delete(request, "health")
		request["kind"] = "health"
	}
	encoded, e := wire.Frame(request, requestCap)
	if errors.Is(e, wire.ErrTooLarge) {
		return result, failure("request_too_large")
	}
	if e != nil {
		return result, failure("unsupported_value")
	}
	if len(encoded)-8 > requestCap {
		return result, failure("request_too_large")
	}
	reply, e := c.exchange(conn, request, replyCap)
	if e != nil {
		return result, e
	}
	if reply["connection"] != c.connection || reply["generation"] != c.generation || reply["id"] != id {
		return result, failure("protocol")
	}
	if exact(reply, "kind", "connection", "generation", "id", "code") && reply["kind"] == "error" {
		return result, remoteError(reply)
	}
	result.Identity = ExpectedIdentity()
	result.RuleProfile = c.ruleProfile
	result.KeyScope = c.scope
	if mode == "health" {
		live, liveError := number(reply["live_workers"])
		configured, countError := number(reply["workers"])
		status := "degraded"
		if live == configured {
			status = "ready"
		}
		if !exact(reply, "kind", "connection", "generation", "id", "status", "identity", "rule_profile", "key_scope", "live_workers", "workers") || liveError != nil || countError != nil || configured < 1 || configured > 32 || live < 0 || live > configured || reply["kind"] != "health" || reply["status"] != status || !reflect.DeepEqual(reply["identity"], object(result.Identity)) || !reflect.DeepEqual(reply["rule_profile"], object(result.RuleProfile)) || !reflect.DeepEqual(reply["key_scope"], object(result.KeyScope)) {
			return result, failure("protocol")
		}
		if live == 0 {
			return result, failure("unavailable")
		}
		c.state.Lock()
		closed := c.closed
		c.state.Unlock()
		if closed {
			return result, failure("closed")
		}
		if expired(ctx) {
			return result, failure("deadline")
		}
		return result, nil
	}
	if !exact(reply, "kind", "connection", "generation", "id", "result", "hits", "findings", "findings_omitted") || reply["kind"] != "result" {
		return result, failure("protocol")
	}
	if mode == "text" {
		if _, ok := reply["result"].(string); !ok {
			return result, failure("protocol")
		}
	}
	result.Content = reply["result"]
	result.Hits = []redact.Hit{}
	result.Findings = []Finding{}
	hits, ok := reply["hits"].([]any)
	if !ok {
		return result, failure("protocol")
	}
	counts := map[string]int{}
	total := 0
	for _, raw := range hits {
		hit, ok := raw.(map[string]any)
		if !ok || !exact(hit, "rule", "count") {
			return result, failure("protocol")
		}
		rule, ok := hit["rule"].(string)
		count, e := number(hit["count"])
		if !ok || !rulePattern.MatchString(rule) || e != nil || count < 1 || counts[rule] != 0 {
			return result, failure("protocol")
		}
		counts[rule] = count
		total += count
		if total > requestCap {
			return result, failure("protocol")
		}
		result.Hits = append(result.Hits, redact.Hit{Rule: rule, Count: count})
	}
	findingsBytes, _ := json.Marshal(reply["findings"])
	if len(findingsBytes) > 65536 {
		return result, failure("protocol")
	}
	findings, ok := reply["findings"].([]any)
	if !ok || len(findings) > 1024 {
		return result, failure("protocol")
	}
	seen := map[string]bool{}
	reported := 0
	for _, raw := range findings {
		f, ok := raw.(map[string]any)
		if !ok || !exact(f, "rule", "fingerprint", "count") {
			return result, failure("protocol")
		}
		rule, rok := f["rule"].(string)
		fp, fok := f["fingerprint"].(string)
		count, e := number(f["count"])
		if !rok || !fok || counts[rule] == 0 || !fingerprintPattern.MatchString(fp) || e != nil || count < 1 || seen[rule+fp] {
			return result, failure("protocol")
		}
		seen[rule+fp] = true
		reported += count
		result.Findings = append(result.Findings, Finding{rule, fp, count})
	}
	result.FindingsOmitted, e = number(reply["findings_omitted"])
	if e != nil || reported+result.FindingsOmitted != total {
		return result, failure("protocol")
	}
	if expired(ctx) {
		return result, failure("deadline")
	}
	c.state.Lock()
	closed = c.closed
	c.state.Unlock()
	if closed {
		return result, failure("closed")
	}
	return result, nil
}
func remoteError(value map[string]any) error {
	code, ok := value["code"].(string)
	if !ok || !remoteCodes[code] {
		return failure("protocol")
	}
	return failure(code)
}
func (c *Client) String(ctx context.Context, text string) (Result, error) {
	return c.request(ctx, "text", text)
}
func (c *Client) Value(ctx context.Context, value any) (Result, error) {
	return c.request(ctx, "value", value)
}
func (c *Client) Health(ctx context.Context) (Identity, error) {
	r, e := c.request(ctx, "health", nil)
	return r.Identity, e
}
func snapshotValue(value any, depth int, budget *int, ctx context.Context) (any, error) {
	if expired(ctx) {
		return nil, failure("deadline")
	}
	*budget++
	if depth > 500 || *budget > requestCap {
		return nil, failure("unsupported_value")
	}
	switch v := value.(type) {
	case nil, bool:
		return v, nil
	case string:
		if !utf8.ValidString(v) {
			return nil, failure("unsupported_value")
		}
		*budget += len(v)
		if *budget > requestCap {
			return nil, failure("request_too_large")
		}
		return v, nil
	case json.Number:
		if len(v) > 4300 {
			return nil, failure("unsupported_value")
		}
		data, e := json.Marshal(v)
		if e != nil {
			return nil, failure("unsupported_value")
		}
		_, e = wire.Decode(data)
		if e != nil {
			return nil, failure("unsupported_value")
		}
		return v, nil
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		data, e := json.Marshal(v)
		if e != nil {
			return nil, failure("unsupported_value")
		}
		return wire.Decode(data)
	case []any:
		if len(v) > requestCap {
			return nil, failure("request_too_large")
		}
		out := make([]any, len(v))
		for i, item := range v {
			x, e := snapshotValue(item, depth+1, budget, ctx)
			if e != nil {
				return nil, e
			}
			out[i] = x
		}
		return out, nil
	case map[string]any:
		if len(v) > requestCap {
			return nil, failure("request_too_large")
		}
		out := make(map[string]any, len(v))
		for k, item := range v {
			if _, e := snapshotValue(k, depth+1, budget, ctx); e != nil {
				return nil, e
			}
			x, e := snapshotValue(item, depth+1, budget, ctx)
			if e != nil {
				return nil, e
			}
			out[k] = x
		}
		return out, nil
	default:
		return nil, failure("unsupported_value")
	}
}
