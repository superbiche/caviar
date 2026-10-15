// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package egress

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/superbiche/caviar/internal/spool"
	"github.com/superbiche/caviar/redact"
)

type Delivery struct {
	EventID string
	Status  string
}

const incidentQueueEvents = 64

// Incident accepts only declared metadata. It has no payload, excerpt or key field.
type Incident struct {
	Kind            string            `json:"kind"`
	Class           *int              `json:"class"`
	Priority        int               `json:"prio"`
	Pass            int               `json:"pass"`
	Consumer        string            `json:"consumer"`
	Instance        string            `json:"instance"`
	StoreSource     *string           `json:"store_source"`
	TrustDomain     string            `json:"trust_domain"`
	KeyEpoch        *string           `json:"key_epoch"`
	Identity        *Identity         `json:"identity"`
	RuleProfile     *RuleProfile      `json:"rule_profile"`
	Rule            *string           `json:"rule"`
	Fingerprint     *string           `json:"fingerprint"`
	Count           int               `json:"count"`
	Code            *string           `json:"code"`
	Signal          *string           `json:"signal"`
	Exposure        string            `json:"exposure"`
	Context         map[string]string `json:"context"`
	OccurredAt      *string           `json:"occurred_at"`
	ObservedAt      string            `json:"observed_at"`
	FindingsOmitted int               `json:"findings_omitted"`
}
type event struct {
	SpecVersion     string    `json:"specversion"`
	ID              string    `json:"id"`
	Source          string    `json:"source"`
	Type            string    `json:"type"`
	Time            string    `json:"time"`
	DataContentType string    `json:"datacontenttype"`
	Subject         *string   `json:"subject"`
	Data            eventData `json:"data"`
}
type eventData struct {
	Schema string `json:"schema"`
	Incident
}
type WriterOptions struct{ Consumer, Instance, TrustDomain, Directory string }
type Writer struct {
	options     WriterOptions
	mu          sync.Mutex
	queue       chan []byte
	queuedBytes int
	closed      bool
	started     bool
	done        chan struct{}
	written     atomic.Uint64
	failed      atomic.Uint64
	blocked     atomic.Int64
}

var incidentCodes = map[string]bool{"key_missing": true, "key_invalid": true, "unavailable": true, "artifact": true, "rules_mismatch": true, "busy": true, "deadline": true, "worker_failure": true, "core_failure": true, "protocol": true, "request_too_large": true, "response_too_large": true, "unsupported_value": true, "closed": true, "invalid_timeout": true, "invalid_deadline": true, "invalid_socket_path": true, "forked_client": true, "invalid_size": true, "invalid_acquire_timeout": true}
var incidentSignals = map[string]bool{"sweep_none": true, "owner_missing": true, "subject_missing": true, "targeted_unavailable": true, "job_failed": true, "distribution_unavailable": true, "registry_invalid": true, "retry_exhausted": true, "delivery_failed": true, "findings_omitted": true}
var metadataPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

func NewWriter(options WriterOptions) (*Writer, error) {
	if !metadataPattern.MatchString(options.Consumer) || !metadataPattern.MatchString(options.Instance) || !metadataPattern.MatchString(options.TrustDomain) {
		return nil, failure("invalid_incident")
	}
	if options.Directory == "" {
		base := os.Getenv("XDG_STATE_HOME")
		if base == "" {
			home, e := os.UserHomeDir()
			if e != nil {
				return nil, failure("incident_delivery_failed")
			}
			base = filepath.Join(home, ".local/state")
		}
		options.Directory = filepath.Join(base, "caviar/incidents")
	}
	if !filepath.IsAbs(options.Directory) || filepath.Clean(options.Directory) != options.Directory {
		return nil, failure("invalid_incident")
	}
	return &Writer{options: options, queue: make(chan []byte, incidentQueueEvents), done: make(chan struct{})}, nil
}
func uuid() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return ""
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
func stringPointer(v string) *string { return &v }
func validIncident(m Incident, subject *string) bool {
	kinds := map[string]bool{"secret_observed": true, "redaction_failed": true, "boundary_unrewritable": true, "incident_delivery_failed": true, "metadata_incomplete": true, "sweep_signal": true}
	if !kinds[m.Kind] || m.Priority < 1 || m.Priority > 2 || m.Pass < 1 || m.Pass > 2 || m.Count < 1 || m.FindingsOmitted < 0 {
		return false
	}
	if m.Class != nil && (*m.Class < 1 || *m.Class > 3) {
		return false
	}
	if m.Exposure != "local_only" && m.Exposure != "storage_seen" && m.Exposure != "unknown" {
		return false
	}
	for _, v := range []*string{subject, m.StoreSource, m.KeyEpoch, m.Rule, m.Code, m.Signal} {
		if v != nil && !metadataPattern.MatchString(*v) {
			return false
		}
	}
	if m.Code != nil && !incidentCodes[*m.Code] || m.Signal != nil && !incidentSignals[*m.Signal] {
		return false
	}
	if m.Fingerprint != nil && !fingerprintPattern.MatchString(*m.Fingerprint) {
		return false
	}
	if m.Identity != nil {
		for _, v := range []string{m.Identity.Release, m.Identity.Rules, m.Identity.Source, m.Identity.Corpus} {
			if !metadataPattern.MatchString(v) {
				return false
			}
		}
	}
	if m.RuleProfile != nil && (m.RuleProfile.Name != "full-1" && m.RuleProfile.Name != "fast-1" || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(m.RuleProfile.Digest)) {
		return false
	}
	allowed := map[string]bool{"tool": true, "hook": true, "session": true, "job": true, "target": true, "registry_digest": true}
	if len(m.Context) > len(allowed) {
		return false
	}
	for k, v := range m.Context {
		if !allowed[k] || !metadataPattern.MatchString(v) {
			return false
		}
	}
	return true
}
func (w *Writer) Emit(m Incident, subject *string) Delivery {
	// Callers must keep metadata stable until Emit returns, as for ordinary Go map APIs.
	if m.Pass == 0 {
		m.Pass = 1
	}
	if m.Count == 0 {
		m.Count = 1
	}
	if m.Exposure == "" {
		m.Exposure = "unknown"
	}
	if m.Context == nil {
		m.Context = map[string]string{}
	}
	if !validIncident(m, subject) {
		w.failed.Add(1)
		return Delivery{"", "failed"}
	}
	m.Consumer = w.options.Consumer
	m.Instance = w.options.Instance
	if m.TrustDomain == "" {
		m.TrustDomain = w.options.TrustDomain
	}
	if !metadataPattern.MatchString(m.TrustDomain) {
		return Delivery{"", "failed"}
	}
	id := uuid()
	if id == "" {
		return Delivery{"", "failed"}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	m.ObservedAt = now
	m.OccurredAt = nil
	data, e := json.Marshal(event{"1.0", id, "urn:caviar:instance:" + w.options.Instance, "me.superbiche.caviar.incident.v1", now, "application/json", subject, eventData{"caviar-incident/1", m}})
	data = append(data, '\n')
	if e != nil || len(data) > 8192 {
		w.failed.Add(1)
		return Delivery{"", "failed"}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || time.Now().UnixNano() < w.blocked.Load() || w.queuedBytes+len(data) > 256<<10 {
		return Delivery{id, "failed"}
	}
	select {
	case w.queue <- data:
		w.queuedBytes += len(data)
		if !w.started {
			w.started = true
			go w.run()
		}
		return Delivery{id, "queued"}
	default:
		w.failed.Add(1)
		return Delivery{id, "failed"}
	}
}
func (w *Writer) Health() (written, failed uint64) { return w.written.Load(), w.failed.Load() }
func (w *Writer) Close() {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
		if !w.started {
			close(w.done)
		}
	}
	w.mu.Unlock()
	select {
	case <-w.done:
	case <-time.After(50 * time.Millisecond):
	}
}
func (w *Writer) run() {
	defer close(w.done)
	for data := range w.queue {
		var err error
		for {
			if time.Now().UnixNano() < w.blocked.Load() {
				err = spool.ErrPersistent
			} else {
				err = spool.Append(context.Background(), w.options.Directory, data)
			}
			if errors.Is(err, spool.ErrRetry) {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			break
		}
		if err != nil {
			w.failed.Add(1)
			if time.Now().UnixNano() >= w.blocked.Load() {
				_, _ = os.Stderr.WriteString("caviar: incident_delivery_failed\n")
			}
			if spool.IsPersistent(err) {
				w.blocked.Store(time.Now().Add(time.Minute).UnixNano())
			}
		} else {
			w.written.Add(1)
		}
		w.mu.Lock()
		w.queuedBytes -= len(data)
		w.mu.Unlock()
	}
}

type FilterOptions struct {
	Mode                 string
	Writer               *Writer
	StoreSource, Subject *string
	Exposure             string
}
type Outcome struct {
	Content   any
	Status    string
	Hits      []redact.Hit
	Error     string
	Incidents []Delivery
}

var defaultOnce sync.Once
var defaultWriter atomic.Pointer[Writer]

func (c *Client) FilterOrOriginal(ctx context.Context, value any, options FilterOptions) Outcome {
	mode := options.Mode
	if mode == "" {
		mode = "text"
	}
	var result Result
	var err error
	if mode == "text" || mode == "value" {
		result, err = c.request(ctx, mode, value)
	} else {
		err = failure("unsupported_value")
	}
	writer := options.Writer
	if writer == nil {
		defaultOnce.Do(func() {
			w, _ := NewWriter(WriterOptions{Consumer: "caviar-go", Instance: uuid(), TrustDomain: "unknown"})
			defaultWriter.Store(w)
		})
		writer = defaultWriter.Load()
	}
	deliveries := []Delivery{}
	emit := func(m Incident) {
		m.StoreSource = options.StoreSource
		m.Exposure = options.Exposure
		if writer == nil {
			deliveries = append(deliveries, Delivery{"", "failed"})
		} else {
			deliveries = append(deliveries, writer.Emit(m, options.Subject))
		}
	}
	if err != nil {
		code := "worker_failure"
		var ce *Error
		if errors.As(err, &ce) {
			code = ce.Code
		}
		class := 1
		if code == "protocol" || code == "unsupported_value" || code == "request_too_large" || code == "response_too_large" {
			class = 2
		}
		emit(Incident{Kind: "redaction_failed", Class: &class, Priority: 1, Code: &code})
		return Outcome{value, "unprocessed", []redact.Hit{}, code, deliveries}
	}
	priority := 2
	if options.Exposure == "storage_seen" {
		priority = 1
	}
	findings := result.Findings
	omitted := result.FindingsOmitted
	if len(findings) > incidentQueueEvents-1 {
		omitted += len(findings) - (incidentQueueEvents - 1)
		findings = findings[:incidentQueueEvents-1]
	}
	if omitted > 0 {
		emit(Incident{Kind: "metadata_incomplete", Priority: 1, Count: omitted, Signal: stringPointer("findings_omitted"), FindingsOmitted: omitted})
	}
	for _, f := range findings {
		emit(Incident{Kind: "secret_observed", Priority: priority, Rule: stringPointer(f.Rule), Fingerprint: stringPointer(f.Fingerprint), Count: f.Count, Identity: &result.Identity, RuleProfile: &result.RuleProfile, TrustDomain: result.KeyScope.Domain, KeyEpoch: &result.KeyScope.Epoch})
	}
	state := "unchanged"
	if len(result.Hits) > 0 {
		state = "redacted"
	}
	return Outcome{result.Content, state, result.Hits, "", deliveries}
}

// CloseIncidents gives the optional default writer the same bounded drain as explicit writers.
// Short-lived programs using the default continuation overlay should defer this call.
func CloseIncidents() {
	if writer := defaultWriter.Load(); writer != nil {
		writer.Close()
	}
}
