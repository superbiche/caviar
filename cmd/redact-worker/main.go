// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas

// caviar-redact-worker hosts strict stdio and supervised socket transports.
// Stdio emits no diagnostics; serve logs fixed failure names, never caller data.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/superbiche/caviar/internal/socketservice"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/superbiche/caviar/internal/wire"
	"github.com/superbiche/caviar/redact"
)

const requestCap = 2 << 20
const responseCap = 8 << 20

// Release/source/corpus are build inputs from the reviewed provenance manifest.
var release string
var source string
var corpus string

func readFrame(r io.Reader) (map[string]any, error)  { return wire.ReadFrame(r, requestCap) }
func writeFrame(w io.Writer, m map[string]any) error { return wire.WriteFrame(w, m, responseCap) }
func fields(m map[string]any, names ...string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return false
		}
	}
	return true
}
func identity(g string) map[string]any {
	return map[string]any{"kind": "ready", "generation": g, "protocol": 1, "release": release, "rules": redact.RulesVersion, "source": source, "corpus": corpus}
}
func serve(r io.Reader, w io.Writer) error {
	init, err := readFrame(r)
	if err != nil {
		return err
	}
	if !fields(init, "kind", "generation", "protocol", "key", "plain") || init["kind"] != "init" || (init["protocol"] != json.Number("1") && init["protocol"] != json.Number("2")) {
		return wire.ErrInvalid
	}
	observations := init["protocol"] == json.Number("2")
	g, ok := init["generation"].(string)
	if !ok || len(g) != 32 {
		return wire.ErrInvalid
	}
	// Key bytes arrive only through stdin and are never emitted or logged.
	plain, ok := init["plain"].(bool)
	if !ok {
		return wire.ErrInvalid
	}
	var key []byte
	if plain {
		if observations {
			return wire.ErrInvalid
		}
		if init["key"] != nil {
			return wire.ErrInvalid
		}
	} else {
		encoded, ok := init["key"].(string)
		if !ok || len(encoded) > 87384 {
			return wire.ErrInvalid
		}
		key, err = base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(key) < 16 || len(key) > 65536 {
			return wire.ErrInvalid
		}
	}
	core := redact.New(key)
	profiles := map[string]*redact.Redactor{"full-1": core}
	if observations {
		fast, e := redact.NewProfile(key, "fast-1")
		if e != nil {
			return e
		}
		profiles["fast-1"] = fast
	}
	ready := identity(g)
	if observations {
		ready["protocol"] = 2
	}
	if err = writeFrame(w, ready); err != nil {
		return err
	}
	maximum := uint64(requestCap)
	if observations {
		maximum = wire.WorkerRequestMaximum
	}
	for seq := uint64(1); ; seq++ {
		m, err := wire.ReadFrame(r, maximum)
		if err != nil {
			return err
		}
		if m["kind"] != "redact" || m["generation"] != g || m["id"] != strconv.FormatUint(seq, 10) {
			return wire.ErrInvalid
		}
		mode, ok := m["mode"].(string)
		if !ok {
			return wire.ErrInvalid
		}
		var result any
		var hits []redact.Hit
		var findings []redact.Finding
		var omitted int
		selected := core
		names := []string{"kind", "generation", "id", "mode", mode}
		if name, present := m["rule_profile"]; present {
			if !observations {
				return wire.ErrInvalid
			}
			text, ok := name.(string)
			if !ok || profiles[text] == nil {
				return wire.ErrInvalid
			}
			selected = profiles[text]
			names = append(names, "rule_profile")
		}
		switch mode {
		case "text":
			if !fields(m, names...) {
				return wire.ErrInvalid
			}
			text, ok := m["text"].(string)
			if !ok {
				return wire.ErrInvalid
			}
			if observations {
				result, hits, findings, omitted, err = selected.StringFindings(text)
			} else {
				result, hits, err = selected.String(text)
			}
		case "value":
			if !fields(m, names...) {
				return wire.ErrInvalid
			}
			if observations {
				result, hits, findings, omitted, err = selected.ValueFindings(m["value"])
			} else {
				result, hits, err = selected.Value(m["value"])
			}
		default:
			return wire.ErrInvalid
		}
		reply := map[string]any{"kind": "result", "generation": g, "id": m["id"]}
		if err != nil {
			reply["error"] = "core_failure"
		} else {
			if hits == nil {
				hits = []redact.Hit{}
			}
			reply["result"] = result
			reply["hits"] = hits
			if observations {
				if findings == nil {
					findings = []redact.Finding{}
				}
				reply["findings"] = findings
				reply["findings_omitted"] = omitted
			}
		}
		if err = writeFrame(w, reply); err != nil {
			if observations && errors.Is(err, wire.ErrTooLarge) {
				refusal := map[string]any{"kind": "result", "generation": g, "id": m["id"], "error": "response_too_large"}
				if e := writeFrame(w, refusal); e != nil {
					return e
				}
				continue
			}
			return err
		}
	}
}
func run(r io.Reader, w io.Writer) (exitCode int) {
	// A panic is a failed generation, not an opportunity to expose a Go stack or
	// return an unredacted fallback. The parent detects EOF and reaps the child.
	defer func() {
		if recover() != nil {
			exitCode = 1
		}
	}()
	if serve(r, w) != nil {
		return 1
	}
	return 0
}
func main() {
	if len(os.Args) == 1 {
		os.Exit(run(os.Stdin, os.Stdout))
	}
	if len(os.Args) == 2 && os.Args[1] == "incident-append" {
		os.Exit(appendRun(os.Stdin, os.Stdout))
	}
	if os.Args[1] != "serve" {
		os.Exit(2)
	}
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	workers := flags.Int("workers", 2, "bounded worker count")
	domain := flags.String("domain", "egress", "trust domain name")
	epoch := flags.String("key-epoch", "initial", "non-secret key revision")
	if flags.Parse(os.Args[2:]) != nil || flags.NArg() != 0 {
		os.Exit(2)
	}
	listener, err := socketservice.Listener()
	if err != nil {
		serveExit(err)
	}
	defer listener.Close()
	key, err := socketservice.Credential(os.Getenv("CREDENTIALS_DIRECTORY"))
	if err != nil {
		serveExit(err)
	}
	defer clear(key)
	executable, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	settings := socketservice.Options{Executable: executable, Identity: map[string]any{"release": release, "rules": redact.RulesVersion, "source": source, "corpus": corpus}, ProfileDigest: redact.FullProfileDigest(source), Key: key, Domain: *domain, Epoch: *epoch, Workers: *workers}
	if err = socketservice.Run(ctx, listener, settings); err != nil {
		serveExit(err)
	}
}

// Only service-level enum diagnostics; never an error repr, caller value or path.
func serveExit(err error) {
	code := "artifact"
	switch err.Error() {
	case "key_missing", "key_invalid", "artifact", "unavailable", "worker_failure", "deadline":
		code = err.Error()
	}
	_, _ = fmt.Fprintln(os.Stderr, "caviar serve: "+code)
	os.Exit(1)
}
