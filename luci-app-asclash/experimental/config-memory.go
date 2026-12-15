//go:build listparser

package main

import (
	"fmt"
	"os"
)

const (
	configBudgetThreshold        = 256 << 10
	configBudgetReserveKiB       = 12 << 10
	configBudgetBytesPerYAMLByte = 40
)

func checkConfigYAMLMemory(size int64, available func() (int64, error)) error {
	// Small profiles stay on the old path. Large YAML builds a tree before
	// the service can use any validated files; budget it before parsing.
	if size < configBudgetThreshold {
		return nil
	}
	if size > maxListBytes {
		return fmt.Errorf("configuration exceeds the %d MiB size limit", maxListBytes>>20)
	}
	required := configBudgetReserveKiB + (size*configBudgetBytesPerYAMLByte+1023)/1024
	free, err := available()
	if err != nil {
		return fmt.Errorf("could not check available RAM before parsing a large configuration: %w", err)
	}
	if free < required {
		return fmt.Errorf("not enough available RAM for this YAML: %d MiB available, estimated safe minimum %d MiB; use external rule lists or free memory", free/1024, (required+1023)/1024)
	}
	return nil
}

func availableConfigRAM() (int64, error) { return nftRebuildAvailable("/proc/meminfo") }

func checkConfigFileMemory(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("configuration must be a regular file")
	}
	return checkConfigYAMLMemory(info.Size(), availableConfigRAM)
}
