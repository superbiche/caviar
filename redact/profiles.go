// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
)

// ErrProfile refuses unknown profiles rather than silently changing coverage.
var ErrProfile = errors.New("redact: unknown rule profile")

// structuralRules are the rows that find a credential by the text around it: a
// header, a URL, a JSON key, a command, a name. Profile fast-1 leaves them out
// and keeps every row that knows a credential by its own format, plus the
// assignments (`API_TOKEN=…`).
var structuralRules = map[string]bool{
	"pem-block": true, "pem-base64": true, "jwk-private": true,
	"signed-url-param": true, "bearer-header": true, "header-credential": true, "bare-bearer-token": true, "basic-auth": true,
	"json-secret-field": true, "json-schema-default": true, "url-credentials": true,
	"cli-flag-secret": true, "mysql-p-flag": true, "sql-password": true, "login-call": true, "piped-password": true,
	"cookie-flag": true, "netrc-password": true, "pgpass-password": true, "openssl-pass": true,
	"named-secret": true,
}

// NewProfile selects coverage explicitly. New is full-1.
func NewProfile(key []byte, name string) (*Redactor, error) {
	if name != "full-1" && name != "fast-1" {
		return nil, ErrProfile
	}
	r := New(key)
	if name == "fast-1" {
		r.fast, r.table, r.needles = true, r.fastRules(), fastNeedles()
	}
	return r, nil
}

// fastRules is the table of fast-1. It reads JWTs last, for the reason that
// lastShapes gives: redact-v10 had no such row there.
func (r *Redactor) fastRules() []rule {
	rows := slices.DeleteFunc(r.rules(), func(ru rule) bool { return structuralRules[ru.id] })
	at := slices.IndexFunc(rows, func(ru rule) bool { return ru.id == "jwt" })
	jwt := rows[at]
	return append(slices.Delete(rows, at, at+1), jwt)
}

// ProfileDescriptor returns a fresh descriptor bound to the entire core source.
// No caller can mutate the redactor's policy through the returned ordered list.
func ProfileDescriptor(name, source string) (map[string]any, error) {
	r, err := NewProfile(nil, name)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(r.table)+1)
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
