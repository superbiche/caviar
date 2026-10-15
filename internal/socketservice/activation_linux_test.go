// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package socketservice

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCredentialFileOnlyAndExactASCIIFormat(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal("scratch directory mode")
	}
	path := filepath.Join(directory, CredentialName)
	for _, tc := range []struct{ input, code string }{
		{"", "key_missing"}, {" \t\r\n", "key_missing"}, {"a", "key_invalid"},
		{"0000000000000000 0000000000000000", "key_invalid"},
		{"\u00a000000000000000000000000000000000", "key_invalid"},
		{"not-hex", "key_invalid"},
	} {
		if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
			t.Fatal("scratch write")
		}
		key, err := Credential(directory)
		if err == nil || err.Error() != tc.code || key != nil {
			t.Fatal("incorrect refusal")
		}
	}
	// Synthetic hex, never a managed consumer credential.
	if err := os.WriteFile(path, []byte(" \t000102030405060708090A0B0C0D0E0F\r\n"), 0600); err != nil {
		t.Fatal("scratch write")
	}
	key, err := Credential(directory)
	if err != nil || !bytes.Equal(key, []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}) {
		t.Fatal("valid credential refused")
	}
	clear(key)
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal("scratch chmod")
	}
	if _, err = Credential(directory); err == nil || err.Error() != "key_invalid" {
		t.Fatal("unsafe mode accepted")
	}
}

func TestCredentialNoSymlinkOrFIFO(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal("scratch directory mode")
	}
	target := filepath.Join(directory, "other")
	if err := os.WriteFile(target, bytes.Repeat([]byte("a"), 32), 0600); err != nil {
		t.Fatal("scratch write")
	}
	if err := os.Symlink(target, filepath.Join(directory, CredentialName)); err != nil {
		t.Fatal("scratch symlink")
	}
	if _, err := Credential(directory); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Remove(filepath.Join(directory, CredentialName)); err != nil {
		t.Fatal("scratch remove")
	}
	if err := syscall.Mkfifo(filepath.Join(directory, CredentialName), 0600); err != nil {
		t.Fatal("scratch fifo")
	}
	if _, err := Credential(directory); err == nil || err.Error() != "key_invalid" {
		t.Fatal("fifo accepted")
	}
	if _, err := Credential(""); err == nil || err.Error() != "key_missing" {
		t.Fatal("missing directory accepted")
	}
}

func TestNoNotifySocketIsSupported(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if err := Ready(); err != nil {
		t.Fatal("optional notify refused")
	}
}
