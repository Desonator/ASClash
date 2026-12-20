//go:build listparser && linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func privateCoreAssetDir(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && uint32(os.Geteuid()) == stat.Uid
}

func coreAssetHandoffIdentity(root, dir, binary string, ready bool) (string, error) {
	suffix, ok := strings.CutPrefix(filepath.Base(dir), ".core-apply.")
	if !ok || suffix == "" || filepath.Clean(dir) != dir || filepath.Dir(dir) != filepath.Clean(root) {
		return "", errors.New("invalid asset handoff directory")
	}
	for _, c := range suffix {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return "", errors.New("invalid asset handoff name")
		}
	}
	if !privateCoreAssetDir(dir) || ready && !privateCoreAssetDir(filepath.Join(dir, "ready")) {
		return "", errors.New("asset handoff directory is not private")
	}
	// Follow the executable link. File identity plus nanosecond mtime
	// rejects replacement or in-place upgrades without rereading the binary.
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("could not identify Clash executable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("could not identify Clash executable")
	}
	return fmt.Sprintf("%d:%d:%d:%d", stat.Dev, stat.Ino, info.Size(), info.ModTime().UnixNano()), nil
}
