// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package redact

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadKeyNeverReplacesInvalidExistingFile(t *testing.T) {
	for _, mode := range []os.FileMode{0600, 0644} {
		path := filepath.Join(t.TempDir(), "key")
		original := []byte("short")
		if mode == 0644 {
			original = bytes.Repeat([]byte("s"), 32)
		}
		if err := os.WriteFile(path, original, mode); err != nil {
			t.Fatal("scratch write")
		}
		if _, err := LoadOrCreateKey(path); err == nil {
			t.Fatal("invalid key accepted")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(after, original) {
			t.Fatal("invalid key replaced")
		}
	}
}
func TestLoadKeyRefusesSymlinkAndDirectory(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	path := filepath.Join(root, "key")
	if err := os.WriteFile(target, bytes.Repeat([]byte("s"), 32), 0600); err != nil {
		t.Fatal("scratch write")
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal("scratch symlink")
	}
	if _, err := LoadOrCreateKey(path); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := LoadOrCreateKey(root); err == nil {
		t.Fatal("directory accepted")
	}
}

func TestLoadKeyNeverReplacesUnreadableExistingFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission refusal requires an unprivileged caller")
	}
	path := filepath.Join(t.TempDir(), "key")
	original := bytes.Repeat([]byte("s"), 32) // synthetic scratch bytes, never printed
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal("scratch write")
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal("scratch stat")
	}
	if err = os.Chmod(path, 0000); err != nil {
		t.Fatal("scratch chmod")
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0600) })
	if _, err = LoadOrCreateKey(path); err == nil {
		t.Fatal("unreadable key accepted")
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0 || after.ModTime() != before.ModTime() {
		t.Fatal("unreadable file replaced or changed")
	}
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal("scratch restore permissions")
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(actual, original) {
		t.Fatal("unreadable key contents changed")
	}
}
