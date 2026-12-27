//go:build listparser

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// GeoSite is expanded into a domain matcher. Its on-disk protobuf size is
// substantially smaller than the objects allocated during validation.
const (
	geoValidationReserveKiB  = 32 << 10
	geoValidationMinimumKiB  = 96 << 10
	geoSiteValidationFactor  = 12
	geoOtherValidationFactor = 4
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

func checkCoreValidationMemory(stage string, available func() (int64, error)) (bool, error) {
	manifest := filepath.Join(stage, "assets.json")
	if _, err := os.Stat(manifest); err != nil {
		return false, err
	}
	assets, err := readCoreAssetSet(manifest)
	if err != nil {
		return false, err
	}
	if len(assets.Geo) == 0 {
		return false, nil
	}

	required := int64(geoValidationReserveKiB)
	for name := range assets.Geo {
		if !validCoreGeoName(name) {
			return false, fmt.Errorf("invalid staged geo database %q", name)
		}
		info, err := os.Stat(filepath.Join(stage, name))
		if err != nil {
			return false, err
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return false, fmt.Errorf("invalid staged geo database %q", name)
		}
		factor := int64(geoOtherValidationFactor)
		if name == "GeoSite.dat" {
			factor = geoSiteValidationFactor
		}
		required += (1 + (info.Size()-1)/1024) * factor
	}
	if required < geoValidationMinimumKiB {
		required = geoValidationMinimumKiB
	}
	info, err := os.Stat(filepath.Join(stage, "config.yaml"))
	if err != nil {
		return false, err
	}
	if info.Size() > maxListBytes {
		return false, fmt.Errorf("configuration exceeds the %d MiB size limit", maxListBytes>>20)
	}
	if info.Size() >= configBudgetThreshold {
		required += (info.Size()*configBudgetBytesPerYAMLByte + 1023) / 1024
	}
	free, err := available()
	if err != nil {
		return false, fmt.Errorf("could not check available RAM before validation with geo databases: %w", err)
	}
	if free < required {
		return false, fmt.Errorf("not enough available RAM to validate with geo databases: %d MiB available, estimated minimum %d MiB", free/1024, (required+1023)/1024)
	}
	return true, nil
}
