// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas

// Package socketservice owns socket lifecycle, never consumer persistence policy.
package socketservice

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"github.com/coreos/go-systemd/v22/activation"
	"github.com/coreos/go-systemd/v22/daemon"
)

const CredentialName = "LIAISON_EGRESS_REDACT_KEY"

// Listener adopts exactly the named socket. It never binds a fallback endpoint.
func Listener() (*net.UnixListener, error) {
	listeners, err := activation.ListenersWithNames()
	if err != nil {
		return nil, errors.New("unavailable")
	}
	valid := len(listeners) == 1 && len(listeners["caviar-egress"]) == 1
	var chosen *net.UnixListener
	if valid {
		chosen, valid = listeners["caviar-egress"][0].(*net.UnixListener)
	}
	if valid {
		address, ok := chosen.Addr().(*net.UnixAddr)
		valid = ok && address.Net == "unix" && filepath.IsAbs(address.Name)
	}
	if !valid {
		for _, group := range listeners {
			for _, item := range group {
				if item != nil {
					_ = item.Close()
				}
			}
		}
		return nil, errors.New("unavailable")
	}
	// The socket unit owns the filesystem entry across activation/restart.
	chosen.SetUnlinkOnClose(false)
	return chosen, nil
}

// Ready is optional outside a real systemd notify unit (consumer test harness).
func Ready() error {
	_, err := daemon.SdNotify(true, daemon.SdNotifyReady)
	if err != nil {
		return errors.New("unavailable")
	}
	return nil
}

// SameUser rejects other-UID peers before reading their frames.
func SameUser(connection *net.UnixConn) bool {
	raw, err := connection.SyscallConn()
	if err != nil {
		return false
	}
	allowed := false
	err = raw.Control(func(fd uintptr) {
		peer, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		allowed = e == nil && peer.Uid == uint32(os.Geteuid())
	})
	return err == nil && allowed
}

// Credential reads the immutable systemd credential file; no key in argv/env.
func Credential(directory string) ([]byte, error) {
	if directory == "" || !filepath.IsAbs(directory) {
		return nil, errors.New("key_missing")
	}
	dirfd, err := syscall.Open(directory, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("key_missing")
	}
	defer syscall.Close(dirfd)
	var info syscall.Stat_t
	if syscall.Fstat(dirfd, &info) != nil || info.Uid != uint32(os.Geteuid()) || info.Mode&0077 != 0 {
		return nil, errors.New("key_invalid")
	}
	fd, err := syscall.Openat(dirfd, CredentialName, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("key_missing")
	}
	file := os.NewFile(uintptr(fd), CredentialName)
	defer file.Close()
	if syscall.Fstat(fd, &info) != nil || info.Mode&syscall.S_IFMT != syscall.S_IFREG || info.Uid != uint32(os.Geteuid()) || info.Mode&0077 != 0 || info.Size > 2*65536+4096 {
		return nil, errors.New("key_invalid")
	}
	encoded, err := io.ReadAll(io.LimitReader(file, 2*65536+4097))
	if err != nil {
		return nil, errors.New("key_invalid")
	}
	defer clear(encoded)
	encoded = bytes.Trim(encoded, " \t\r\n\v\f")
	if len(encoded) == 0 {
		return nil, errors.New("key_missing")
	}
	if len(encoded) < 32 || len(encoded) > 2*65536 || len(encoded)%2 != 0 {
		return nil, errors.New("key_invalid")
	}
	key := make([]byte, len(encoded)/2)
	if _, err = hex.Decode(key, encoded); err != nil {
		clear(key)
		return nil, errors.New("key_invalid")
	}
	return key, nil
}
