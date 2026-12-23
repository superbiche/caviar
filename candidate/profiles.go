// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// ErrProfile refuses unknown profiles rather than silently changing coverage.
var ErrProfile = errors.New("redact: unknown rule profile")

// fastRules retains vendor-shaped rows and the existing assignment row from full-1.
// Generic structural receivers, headers, URLs, PEM and JWT remain omitted.
var fastRules = [...]string{
	"aws-access-key", "openai-key", "github-token", "github-fine-grained-pat",
	"gitlab-token", "liaison-letterbox-token", "slack-token", "google-api-key",
	"stripe-key", "huggingface-token", "npm-token", "pypi-token", "tailscale-key",
	"age-secret-key", "grafana-token", "env-secret-assignment",
	"github-stateless-token", "gitlab-job-token", "cloudflare-token", "gemini-auth-key",
	"antiphon-capability-token",
}

// NewProfile explicitly selects coverage. New and legacy APIs remain full-1.
func NewProfile(key []byte, name string) (*Redactor, error) {
	if name != "full-1" && name != "fast-1" && name != "full-2" {
		return nil, ErrProfile
	}
	r := New(key)
	r.fast, r.extended = name == "fast-1", name == "full-2"
	r.table = r.profileRules()
	if r.fast {
		r.needles = fastNeedles()
	} else if r.extended {
		r.needles = extendedNeedles()
	}
	return r, nil
}

func (r *Redactor) profileRules() []rule {
	all := r.rules()
	if r.extended {
		return append(all, r.extendedRules()...)
	}
	if !r.fast {
		return all
	}
	selected := make([]rule, 0, len(fastRules))
	for _, rule := range all {
		for _, name := range fastRules {
			if rule.id == name {
				selected = append(selected, rule)
				break
			}
		}
	}
	return selected
}

// ProfileDescriptor returns a fresh descriptor bound to the entire core source.
// No caller can mutate the redactor's policy through the returned ordered list.
func ProfileDescriptor(name, source string) (map[string]any, error) {
	r, err := NewProfile(nil, name)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, 36)
	for _, rule := range r.table {
		names = append(names, rule.id)
		if rule.id == "json-schema-default" {
			names = append(names, "json-secret-object")
		}
	}
	return map[string]any{"name": name, "rules": RulesVersion, "source": source, "ordered_rules": names}, nil
}

// ProfileDigest binds profile name, complete core source, rule version and order.
func ProfileDigest(name, source string) (string, error) {
	descriptor, err := ProfileDescriptor(name, source)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(descriptor)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// FullProfileDigest retains the existing full-1 caller surface.
func FullProfileDigest(source string) string {
	digest, _ := ProfileDigest("full-1", source)
	return digest
}
