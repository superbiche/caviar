// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
package redact

import (
	"encoding/hex"
	"errors"
	"sort"
)

var ErrFindingsKey = errors.New("findings require a keyed redactor")

// Finding contains only actually applied redactions. It never contains values.
type Finding struct {
	Rule        string `json:"rule"`
	Fingerprint string `json:"fingerprint"`
	Count       int    `json:"count"`
}

type findingKey struct{ rule, fingerprint string }
type observations struct {
	pending map[span]string
	applied map[findingKey]int
	omitted int
}

// Recorder creates per-operation state. Never share it across concurrent calls.
// The source Redactor remains immutable and safe for existing concurrent callers.
func (r *Redactor) recorder() *Redactor {
	copy := *r
	copy.observations = &observations{pending: make(map[span]string), applied: make(map[findingKey]int)}
	// Bound receiver closures to this operation, not to the shared source Redactor.
	copy.table = copy.rules()
	if copy.fast {
		copy.table = copy.fastRules()
	}
	return &copy
}

func markerDigest(ruleID string, digest [32]byte) string {
	return "[REDACTED:" + ruleID + ":" + hex.EncodeToString(digest[:4]) + "]"
}

func (r *Redactor) captureSpan(a, b int, ruleID, value string) span {
	digest := r.digest(value)
	sp := span{a, b, markerDigest(ruleID, digest), ruleID}
	if r.observations != nil && len(r.observations.pending) < 4096 {
		r.observations.pending[sp] = "hmac-sha256:v1:" + hex.EncodeToString(digest[:])
	}
	return sp
}

func (r *Redactor) record(ruleID, fingerprint string) {
	if r.observations == nil {
		return
	}
	key := findingKey{ruleID, fingerprint}
	if fingerprint == "" {
		r.observations.omitted++
		return
	}
	if _, found := r.observations.applied[key]; !found && len(r.observations.applied) >= 256 {
		r.observations.omitted++
		return
	}
	r.observations.applied[key]++
}

func (r *Redactor) appliedMarker(ruleID, value string) string {
	digest := r.digest(value)
	if r.observations != nil {
		r.record(ruleID, "hmac-sha256:v1:"+hex.EncodeToString(digest[:]))
	}
	return markerDigest(ruleID, digest)
}

func (r *Redactor) applySpans(d *document, spans []span, o *owned) (string, map[string]int) {
	var onApplied func(span)
	if r.observations != nil {
		onApplied = func(sp span) { r.record(sp.rule, r.observations.pending[sp]) }
	}
	out, counts := applySpansObserved(d.s, keepSecrets(d, spans), o, onApplied)
	if r.observations != nil {
		clear(r.observations.pending)
	}
	return out, counts
}

func (r *Redactor) findings() ([]Finding, int) {
	out := make([]Finding, 0, len(r.observations.applied))
	for key, count := range r.observations.applied {
		out = append(out, Finding{key.rule, key.fingerprint, count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rule != out[j].Rule {
			return out[i].Rule < out[j].Rule
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out, r.observations.omitted
}

// StringFindings preserves String's output/hits and adds bounded full keyed digests.
// Plain mode refuses: an unkeyed candidate digest is not an incident fingerprint.
func (r *Redactor) StringFindings(s string) (string, []Hit, []Finding, int, error) {
	if len(r.hmacKey) == 0 {
		return "", nil, nil, 0, ErrFindingsKey
	}
	call := r.recorder()
	out, hits, err := call.String(s)
	if err != nil {
		return "", nil, nil, 0, err
	}
	findings, omitted := call.findings()
	return out, hits, findings, omitted, nil
}

// ValueFindings has Value's representation semantics, not serialized-byte fidelity.
func (r *Redactor) ValueFindings(value any) (any, []Hit, []Finding, int, error) {
	if len(r.hmacKey) == 0 {
		return nil, nil, nil, 0, ErrFindingsKey
	}
	call := r.recorder()
	out, hits, err := call.Value(value)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	findings, omitted := call.findings()
	return out, hits, findings, omitted, nil
}
