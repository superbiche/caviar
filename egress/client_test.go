// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
package egress

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/superbiche/caviar/internal/wire"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func shortRoot(t *testing.T) string {
	t.Helper()
	root, e := os.MkdirTemp("/tmp", "caviar-egress-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return root
}
func peer(t *testing.T, handle func(*net.UnixConn)) string {
	t.Helper()
	root := shortRoot(t)
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(root, "s")
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		c, e := listener.AcceptUnix()
		if e == nil {
			defer c.Close()
			handle(c)
		}
	}()
	return path
}
func ready(c *net.UnixConn) error {
	req, e := wire.ReadFrame(c, 16384)
	if e != nil {
		return e
	}
	return wire.WriteFrame(c, map[string]any{"kind": "ready", "profile": profile, "connection": req["connection"], "generation": "0123456789abcdef0123456789abcdef", "identity": object(ExpectedIdentity()), "rule_profile": object(selectedProfile()), "key_scope": map[string]any{"domain": "scratch", "epoch": "test"}}, 16384)
}

// lateContext has a deadline and never says that it passed, as a real context
// does for an instant.
type lateContext struct {
	context.Context
	cutoff time.Time
}

func (c lateContext) Deadline() (time.Time, bool) { return c.cutoff, true }

// TestConnectionTimeoutIsADeadline: the connection has the deadline of the
// context and can report it first.
func TestConnectionTimeoutIsADeadline(t *testing.T) {
	for _, initialized := range []bool{false, true} {
		path := peer(t, func(c *net.UnixConn) {
			if initialized && ready(c) != nil {
				return
			}
			_, _ = c.Read(make([]byte, requestCap)) // the request
			_, _ = c.Read(make([]byte, 1))          // until the client leaves
		})
		c, e := NewClient(path, 5*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		_, e = c.String(lateContext{context.Background(), time.Now().Add(100 * time.Millisecond)}, "ordinary")
		var ce *Error
		if !errors.As(e, &ce) || ce.Code != "deadline" {
			t.Errorf("initialized %v: %v, want deadline", initialized, e)
		}
		_ = c.Close()
	}
}

// TestExpiredCallIsADeadline: a call that expires before it has a connection
// is not an unavailable service.
func TestExpiredCallIsADeadline(t *testing.T) {
	path := peer(t, func(c *net.UnixConn) { _ = ready(c) })
	c, e := NewClient(path, 5*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	big := make([]any, 200_000)
	for i := range big {
		big[i] = "a"
	}
	late := func(d time.Duration) context.Context {
		return lateContext{context.Background(), time.Now().Add(d)}
	}
	_, snapshot := c.Value(late(time.Millisecond), big)
	_, dial := c.connect(late(-time.Second))
	_, start := c.Health(late(-time.Second))
	for name, e := range map[string]error{"snapshot": snapshot, "dial": dial, "start": start} {
		var ce *Error
		if !errors.As(e, &ce) || ce.Code != "deadline" {
			t.Errorf("%s: %v, want deadline", name, e)
		}
	}
}
func TestSocketSnapshotAndNoReplay(t *testing.T) {
	path := peer(t, func(c *net.UnixConn) {
		if ready(c) != nil {
			return
		}
		r, e := wire.ReadFrame(c, requestCap)
		if e != nil {
			return
		}
		_ = wire.WriteFrame(c, map[string]any{"kind": "result", "connection": r["connection"], "generation": r["generation"], "id": r["id"], "result": r["value"], "hits": []any{}, "findings": []any{}, "findings_omitted": 0}, replyCap)
	})
	c, e := NewClient(path, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	v := map[string]any{"number": json.Number("123456789012345678901234567890")}
	r, e := c.Value(context.Background(), v)
	if e != nil || !reflect.DeepEqual(r.Content, v) {
		t.Fatalf("lossless result: %T %v", r.Content, e)
	}
}
func TestContextDeadlineCancelsRead(t *testing.T) {
	path := peer(t, func(c *net.UnixConn) {
		_ = ready(c)
		_, _ = wire.ReadFrame(c, requestCap)
		time.Sleep(100 * time.Millisecond)
	})
	c, e := NewClient(path, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, e = c.String(ctx, "ordinary")
	var ce *Error
	if !errors.As(e, &ce) || ce.Code != "deadline" {
		t.Fatalf("wrong code: %v", e)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("deadline did not interrupt read")
	}
}
func TestFilterFailureRetainsOriginalAndReportsOffline(t *testing.T) {
	root := shortRoot(t)
	writer, e := NewWriter(WriterOptions{"test", "scratch", "test", filepath.Join(root, "sink")})
	if e != nil {
		t.Fatal(e)
	}
	c, e := NewClient(filepath.Join(root, "absent"), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	original := map[string]any{"ordinary": "retained"}
	out := c.FilterOrOriginal(context.Background(), original, FilterOptions{Mode: "value", Writer: writer})
	writer.Close()
	drained(t, writer)
	if out.Status != "unprocessed" || out.Error != "unavailable" || len(out.Incidents) != 1 {
		t.Fatal("missing original/report outcome")
	}
	out.Content.(map[string]any)["check"] = "same"
	if original["check"] != "same" {
		t.Fatal("fallback is not original object")
	}
	files, e := filepath.Glob(filepath.Join(root, "sink", "events.open.jsonl"))
	if e != nil || len(files) != 1 {
		t.Fatal("missing durable incident")
	}
	data, e := os.ReadFile(files[0])
	if e != nil {
		t.Fatal(e)
	}
	var event map[string]any
	if json.Unmarshal(data, &event) != nil {
		t.Fatal("invalid event")
	}
	if _, found := event["data"].(map[string]any)["value"]; found {
		t.Fatal("payload reached incident")
	}
}
func TestCustomMarshalIsNeverCalled(t *testing.T) {
	called := false
	_, e := snapshotValue(customValue{&called}, 0, new(int), context.Background())
	if e == nil || called {
		t.Fatal("custom value accepted or invoked")
	}
}

type customValue struct{ called *bool }

func (v customValue) MarshalJSON() ([]byte, error) { *v.called = true; return []byte(`"bad"`), nil }

// Set only by the scratch real-server campaign, never read by service/runtime code.
func TestNativeRealServer(t *testing.T) {
	path := os.Getenv("CAVIAR_TEST_SOCKET")
	if path == "" {
		t.Skip("scratch systemd-socket-activate campaign supplies endpoint")
	}
	c, e := NewClient(path, 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	ctx := context.Background()
	id, e := c.Health(ctx)
	if e != nil || id != ExpectedIdentity() {
		t.Fatalf("real health: %v", e)
	}
	r, e := c.String(ctx, "ordinary native sentence")
	if e != nil || r.Content != "ordinary native sentence" || len(r.Hits) != 0 {
		t.Fatal("real native ordinary parity")
	}
	witness := "Authorization: Bearer " + strings.Repeat("1234abcd", 5)
	r, e = c.String(ctx, witness)
	if e != nil || r.Content == witness || len(r.Findings) != 1 {
		t.Fatalf("real keyed findings: %v", e)
	}
	again, e := c.String(ctx, r.Content.(string))
	if e != nil || again.Content != r.Content || len(again.Hits) != 0 {
		t.Fatal("real native idempotence")
	}
}

func TestNativeRealFingerprintNormalization(t *testing.T) {
	path := os.Getenv("CAVIAR_TEST_SOCKET")
	if path == "" {
		t.Skip("scratch canonical-key campaign supplies endpoint")
	}
	c, e := NewClient(path, 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	numeric := "123456789012345678901234567890"
	escaped := "F1x9\"Q7\\z4suffix"
	raw, e := json.Marshal(escaped)
	if e != nil {
		t.Fatal(e)
	}
	cases := []struct {
		mode  string
		input any
		bytes string
	}{
		{"text", `{"password":` + numeric + `}`, numeric},
		{"value", map[string]any{"password": json.Number(numeric)}, numeric},
		{"text", `{"password":` + string(raw) + `}`, string(raw[1 : len(raw)-1])},
		{"value", map[string]any{"password": escaped}, escaped},
		{"value", map[string]any{"password": json.Number("1.23456789e-9")}, "1.23456789e-09"},
	}
	for _, tc := range cases {
		r, e := c.request(context.Background(), tc.mode, tc.input)
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(tc.bytes))
		want := "hmac-sha256:v1:" + hex.EncodeToString(mac.Sum(nil))
		if e != nil || len(r.Findings) != 1 || r.Findings[0].Fingerprint != want {
			t.Fatal("native wire normalization mismatch")
		}
	}
}

func TestPackagedIdentityAndProfilePins(t *testing.T) {
	raw, e := os.ReadFile("../docs/UPSTREAM.json")
	if e != nil {
		t.Fatal(e)
	}
	var pins map[string]any
	if json.Unmarshal(raw, &pins) != nil {
		t.Fatal("invalid source pins")
	}
	id := ExpectedIdentity()
	if id.Rules != pins["rules"] || id.Source != pins["source"] || id.Corpus != pins["corpus_sha256"] {
		t.Fatal("Go overlay identity differs from worker provenance")
	}
	// The worker build takes its release from the [project] version in pyproject.toml
	// (scripts/build.py); the client compares the whole ready identity, so the two must agree.
	raw, e = os.ReadFile("../pyproject.toml")
	if e != nil {
		t.Fatal(e)
	}
	project := string(raw)
	start := strings.Index(project, "\n[project]\n")
	if start < 0 {
		t.Fatal("pyproject.toml has no [project] table")
	}
	project = project[start+len("\n[project]\n"):]
	if end := strings.Index(project, "\n["); end >= 0 {
		project = project[:end]
	}
	version := regexp.MustCompile(`(?m)^version = "([^"\n]+)"$`).FindStringSubmatch(project)
	if version == nil || id.Release != version[1] {
		t.Fatal("Go packaged release differs from the worker release in pyproject.toml")
	}
	raw, e = os.ReadFile("../docs/RULE-PROFILES.json")
	if e != nil {
		t.Fatal(e)
	}
	var profiles map[string]any
	if json.Unmarshal(raw, &profiles) != nil {
		t.Fatal("invalid profile descriptor")
	}
	descriptor := profiles["profiles"].(map[string]any)["full-1"]
	canonical, e := json.Marshal(descriptor)
	if e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256(canonical)
	if hex.EncodeToString(digest[:]) != selectedProfile().Digest {
		t.Fatal("Go ordered profile differs from packaged descriptor")
	}
}

func TestNativeRealFastProfile(t *testing.T) {
	path := os.Getenv("CAVIAR_TEST_SOCKET")
	if path == "" {
		t.Skip("scratch real-server campaign supplies endpoint")
	}
	c, err := NewProfileClient(path, 3*time.Second, "fast-1")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	if _, err = c.Health(ctx); err != nil {
		t.Fatal("fast health failed")
	}
	generic := "Authorization: Bearer " + strings.Repeat("1234abcd", 5)
	got, err := c.String(ctx, generic)
	if err != nil || got.Content != generic || len(got.Hits) != 0 || got.RuleProfile.Name != "fast-1" {
		t.Fatal("generic omission/profile identity failed")
	}
	shaped := "lbx1" + "_" + strings.Repeat("1234abcd", 5)
	value := map[string]any{"password": "ordinaryidentifier", "secret": json.Number("123456789"), "nested": map[string]any{"default": shaped}}
	got, err = c.Value(ctx, value)
	if err != nil || len(got.Hits) != 1 || got.Hits[0].Rule != "liaison-letterbox-token" || len(got.Findings) != 1 || got.Findings[0].Rule != "liaison-letterbox-token" {
		t.Fatal("selected rule or observations failed")
	}
	output := got.Content.(map[string]any)
	if output["password"] != "ordinaryidentifier" || output["secret"] != json.Number("123456789") {
		t.Fatal("omitted structured receiver ran")
	}
}
