// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas

// Package spool implements the shared Linux append/rotation primitive. It has
// no network, key, incident-policy or persistent daemon dependency.
package spool

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const RecordCap = 8192
const SegmentCap = 8 << 20
const Budget = 256 << 20
const Active = "events.open.jsonl"
const Lock = ".append.lock"
const maxFiles = 4098 // bounded enumeration, including lock and active tail

var ErrDelivery = errors.New("incident_delivery_failed")
var ErrRetry = fmt.Errorf("%w: retry", ErrDelivery)
var ErrPersistent = fmt.Errorf("%w: persistent", ErrDelivery)

// IsPersistent excludes ambiguous I/O and pre-write contention.
func IsPersistent(err error) bool {
	return errors.Is(err, ErrPersistent) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EROFS) || errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) || errors.Is(err, unix.ELOOP)
}

var sealedName = regexp.MustCompile(`^segment-[0-9a-f]{32}\.jsonl$`)

// directory walks held directory descriptors, never follows an ancestor symlink.
func directory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 4096 || path == "/" {
		return nil, ErrPersistent
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(e, unix.ENOENT) {
			e = unix.Mkdirat(fd, part, 0700)
			if e != nil && !errors.Is(e, unix.EEXIST) {
				_ = unix.Close(fd)
				return nil, e
			}
			next, e = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		_ = unix.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
	}
	var stat unix.Stat_t
	if err = unix.Fstat(fd, &stat); err != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&07777 != 0700 {
		_ = unix.Close(fd)
		return nil, ErrPersistent
	}
	return os.NewFile(uintptr(fd), path), nil
}
func openFile(dir int, name string, flags int) (*os.File, error) {
	fd, err := unix.Openat(dir, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err = unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&07777 != 0600 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		_ = unix.Close(fd)
		return nil, ErrPersistent
	}
	return os.NewFile(uintptr(fd), name), nil
}
func lock(ctx context.Context, fd int) error {
	for {
		if ctx.Err() != nil {
			return ErrRetry
		}
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return err
		}
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ErrRetry
		case <-timer.C:
		}
	}
}
func totalBytes(dir *os.File) (int64, error) {
	if _, err := dir.Seek(0, 0); err != nil {
		return 0, err
	}
	entries, err := dir.ReadDir(maxFiles + 1)
	if err != nil && err != io.EOF {
		return 0, err
	}
	if len(entries) > maxFiles {
		return 0, ErrPersistent
	}
	var total int64
	for _, entry := range entries {
		name := entry.Name()
		if name != Lock && name != Active && !sealedName.MatchString(name) {
			return 0, ErrPersistent
		}
		file, e := openFile(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK)
		if e != nil {
			return 0, e
		}
		info, e := file.Stat()
		_ = file.Close()
		if e != nil || (name == Lock && info.Size() != 0) {
			return 0, ErrPersistent
		}
		if name != Lock {
			if info.Size() > SegmentCap {
				return 0, ErrPersistent
			}
			total += info.Size()
			if total > Budget {
				return 0, ErrPersistent
			}
		}
	}
	return total, nil
}
func rotate(dir int) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	name := "segment-" + hex.EncodeToString(nonce[:]) + ".jsonl"
	if err := unix.Renameat2(dir, Active, dir, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return unix.Fsync(dir)
}

// Append uses one O_APPEND write per record, inside the common quota/rotation
// lock. Admission retries are at most 50 ms. Disk I/O belongs to a background
// writer (or bounded helper); this never promises an fsync latency bound.
func Append(ctx context.Context, path string, record []byte) error {
	if len(record) == 0 || len(record) > RecordCap || record[len(record)-1] != '\n' || bytes.Count(record, []byte{'\n'}) != 1 {
		return ErrPersistent
	}
	ctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	dir, err := directory(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	mutex, err := openFile(int(dir.Fd()), Lock, unix.O_RDWR|unix.O_CREAT|unix.O_NONBLOCK)
	if err != nil {
		return err
	}
	defer mutex.Close()
	if err = lock(ctx, int(mutex.Fd())); err != nil {
		return err
	}
	locked := true
	defer func() {
		if locked {
			_ = unix.Flock(int(mutex.Fd()), unix.LOCK_UN)
		}
	}()
	total, err := totalBytes(dir)
	if err != nil {
		return err
	}
	if total+int64(len(record)) > Budget {
		return ErrPersistent
	}
	file, err := openFile(int(dir.Fd()), Active, unix.O_RDWR|unix.O_APPEND|unix.O_CREAT|unix.O_NONBLOCK)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	var last [1]byte
	damaged := false
	if info.Size() > 0 {
		n, e := unix.Pread(int(file.Fd()), last[:], info.Size()-1)
		if e != nil || n != 1 {
			return ErrDelivery
		}
		damaged = last[0] != '\n'
	}
	if info.Size()+int64(len(record)) > SegmentCap || damaged {
		if err = file.Sync(); err != nil {
			return err
		}
		if err = rotate(int(dir.Fd())); err != nil {
			return err
		}
		_ = file.Close()
		file, err = openFile(int(dir.Fd()), Active, unix.O_RDWR|unix.O_APPEND|unix.O_CREAT|unix.O_EXCL|unix.O_NONBLOCK)
		if err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ErrRetry
	}
	n, err := unix.Write(int(file.Fd()), record)
	if err != nil || n != len(record) {
		return ErrDelivery
	} // never retry a partial write
	if err = unix.Flock(int(mutex.Fd()), unix.LOCK_UN); err != nil {
		return err
	}
	locked = false
	if err = unix.Fdatasync(int(file.Fd())); err != nil {
		return err
	}
	return dir.Sync()
}
