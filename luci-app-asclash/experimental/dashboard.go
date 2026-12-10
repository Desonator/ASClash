//go:build listparser

package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const dashboardArchive = "https://github.com/Desonator/zashboard-fork/releases/download/v3.30.31/dist-no-fonts.zip"
const dashboardDigest = "a8feda156f558096ee47460339a3715d01661cbeca289a02a3e6d8ffde199851"
const dashboardDirectory = "asclash-zashboard-v3.30.31"
const dashboardArchiveLimit = 4 << 20
const dashboardExpandedLimit = 32 << 20

type dashboardConfig struct {
	UI         string `yaml:"external-ui" json:"-"`
	Controller string `yaml:"external-controller" json:"controller"`
	TLS        string `yaml:"external-controller-tls" json:"tls"`
}

func readDashboardConfig(root string) (dashboardConfig, error) {
	var config dashboardConfig
	data, err := os.ReadFile(filepath.Join(root, "config.yaml"))
	if err != nil {
		return config, err
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		return config, fmt.Errorf("cannot read dashboard settings from the active configuration")
	}
	return config, nil
}

func dashboardUI(root string) (string, error) {
	config, err := readDashboardConfig(root)
	if err != nil {
		return "", err
	}
	if config.UI == "" {
		return "", fmt.Errorf("the dashboard is disabled in the active configuration")
	}
	dir := config.UI
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(root, dir)
	}
	return filepath.Abs(dir)
}

func dashboardTreeHash(dir string) (string, error) {
	index, err := os.Lstat(filepath.Join(dir, "index.html"))
	if err != nil || !index.Mode().IsRegular() || index.Size() == 0 {
		return "", fmt.Errorf("dashboard has no usable index.html")
	}
	hash := sha256.New()
	var count, size int64
	err = filepath.WalkDir(dir, func(name string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		count++
		if !info.Mode().IsRegular() || count > 2048 || info.Size() > dashboardExpandedLimit-size {
			return fmt.Errorf("unsupported dashboard file or size")
		}
		size += info.Size()
		relative, err := filepath.Rel(dir, name)
		if err != nil {
			return err
		}
		fmt.Fprintf(hash, "%q:%d\n", filepath.ToSlash(relative), info.Size())
		file, err := os.Open(name)
		if err != nil {
			return err
		}
		defer file.Close()
		n, err := io.Copy(hash, io.LimitReader(file, info.Size()+1))
		if err != nil || n != info.Size() {
			return fmt.Errorf("dashboard file changed while checking it")
		}
		return nil
	})
	return fmt.Sprintf("%x", hash.Sum(nil)), err
}

func dashboardTrustPath(root, uiDir string) string {
	return filepath.Join(root, fmt.Sprintf(".luci-dashboard-trust-%x", sha256.Sum256([]byte(dashboardDigest+uiDir))))
}

type dashboardLocation struct {
	Dir     string
	RealDir string
}

func rememberDashboardDirectory(root, dir string) error {
	record := dashboardTrustPath(root, dir) + ".path"
	if _, err := os.Lstat(record); err == nil {
		// Keep the original location if a directory alias has been redirected.
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	data, err := json.Marshal(dashboardLocation{Dir: dir, RealDir: realDir})
	if err != nil {
		return err
	}
	return writeDashboardState(record, string(data))
}

func rememberVerifiedDashboard(root, dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !verifiedDashboard(root, dir) {
		return nil
	}
	return rememberDashboardDirectory(root, dir)
}

func verifiedDashboard(root, uiDir string) bool {
	return verifiedDashboardAt(root, uiDir, filepath.Join(uiDir, dashboardDirectory))
}

func verifiedDashboardAt(root, uiDir, target string) bool {
	expected, err := os.ReadFile(dashboardTrustPath(root, uiDir))
	if err != nil {
		return false
	}
	actual, err := dashboardTreeHash(target)
	return err == nil && actual == string(expected)
}

func writeDashboardState(name, value string) error {
	file, err := os.CreateTemp(filepath.Dir(name), ".luci-dashboard-state-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.WriteString(value)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), name)
}

func installDashboardArchive(root, uiDir string, data []byte, digest string) error {
	if len(data) > dashboardArchiveLimit || fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
		return fmt.Errorf("dashboard archive SHA-256 verification failed")
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	if len(archive.File) > 2048 {
		return fmt.Errorf("dashboard archive has too many files")
	}
	stage, err := os.MkdirTemp(uiDir, ".asclash-zashboard-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	var expanded uint64
	for _, entry := range archive.File {
		if entry.Name == "dist/" && entry.FileInfo().IsDir() {
			continue
		}
		relative, ok := strings.CutPrefix(strings.TrimSuffix(entry.Name, "/"), "dist/")
		if !ok || !filepath.IsLocal(relative) || path.Clean(relative) != relative ||
			strings.Contains(relative, "\\") {
			return fmt.Errorf("invalid dashboard archive path")
		}
		target := filepath.Join(stage, relative)
		if entry.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			continue
		}
		if !entry.Mode().IsRegular() || entry.UncompressedSize64 > dashboardExpandedLimit-expanded {
			return fmt.Errorf("unsupported dashboard archive entry or size")
		}
		expanded += entry.UncompressedSize64
		if err := extractDashboardFile(entry, target); err != nil {
			return err
		}
	}
	treeHash, err := dashboardTreeHash(stage)
	if err != nil {
		return err
	}
	if err := os.Chmod(stage, 0755); err != nil {
		return err
	}
	target := filepath.Join(uiDir, dashboardDirectory)
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		return fmt.Errorf("dashboard installation destination already exists or is inaccessible")
	}
	// The caller serializes changes. Publish trust first so an interruption
	// cannot leave a successfully published tree with no verification record.
	if err := writeDashboardState(dashboardTrustPath(root, uiDir), treeHash); err != nil {
		return err
	}
	if err := rememberDashboardDirectory(root, uiDir); err != nil {
		return err
	}
	return os.Rename(stage, target)
}

func extractDashboardFile(entry *zip.File, target string) error {
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	reader, err := entry.Open()
	if err != nil {
		return err
	}
	defer reader.Close()
	writer, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(writer, io.LimitReader(reader, int64(entry.UncompressedSize64)+1))
	closeErr := writer.Close()
	if copyErr != nil {
		return copyErr
	}
	if n != int64(entry.UncompressedSize64) {
		return fmt.Errorf("invalid dashboard archive entry size")
	}
	return closeErr
}

func downloadDashboardArchive() ([]byte, error) {
	client := http.Client{Timeout: 18 * time.Second}
	response, err := client.Get(dashboardArchive)
	if err != nil {
		return nil, fmt.Errorf("dashboard archive download failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dashboard archive download returned HTTP %d", response.StatusCode)
	}
	return io.ReadAll(io.LimitReader(response.Body, dashboardArchiveLimit+1))
}

const dashboardPreferenceFile = ".luci-dashboard-selection.json"
const dashboardLegacyURL = ".luci-dashboard-url"
const dashboardLegacyFork = ".luci-dashboard-fork"

var errInvalidDashboardPreference = errors.New("invalid dashboard preference")

type dashboardPreference struct {
	URL              string `json:"url"`
	Fork             string `json:"fork"`
	LegacyForkMarker bool   `json:"legacyForkMarker,omitempty"`
}

func readDashboardPreference(root string) (dashboardPreference, error) {
	var pref dashboardPreference
	name := filepath.Join(root, dashboardPreferenceFile)
	if _, err := os.Lstat(name); err == nil {
		data, err := os.ReadFile(name)
		if err != nil {
			return pref, err
		}
		var stored struct {
			URL              *string `json:"url"`
			Fork             *string `json:"fork"`
			LegacyForkMarker bool    `json:"legacyForkMarker"`
		}
		if err := json.Unmarshal(data, &stored); err != nil {
			return pref, fmt.Errorf("%w: %v", errInvalidDashboardPreference, err)
		}
		if stored.URL == nil || stored.Fork == nil {
			return pref, errInvalidDashboardPreference
		}
		return dashboardPreference{URL: *stored.URL, Fork: *stored.Fork, LegacyForkMarker: stored.LegacyForkMarker}, nil
	} else if !os.IsNotExist(err) {
		return pref, err
	}
	return readLegacyDashboardPreference(root)
}

func readLegacyDashboardPreference(root string) (dashboardPreference, error) {
	oldURL, err := os.ReadFile(filepath.Join(root, dashboardLegacyURL))
	if err != nil && !os.IsNotExist(err) {
		return dashboardPreference{}, err
	}
	legacyFork := filepath.Join(root, dashboardLegacyFork)
	oldFork, err := os.ReadFile(legacyFork)
	if err != nil && !os.IsNotExist(err) {
		return dashboardPreference{}, err
	}
	// Keep removal blocked even if a legacy marker is empty or a dangling link.
	_, markerErr := os.Lstat(legacyFork)
	return dashboardPreference{
		URL:              strings.TrimSpace(string(oldURL)),
		Fork:             string(oldFork),
		LegacyForkMarker: len(oldFork) == 0 && !os.IsNotExist(markerErr),
	}, nil
}

func saveDashboardPreference(root string, pref dashboardPreference) error {
	previous, err := readDashboardPreference(root)
	if errors.Is(err, errInvalidDashboardPreference) {
		// An explicit selection can recover from a corrupt snapshot.
		previous, err = readLegacyDashboardPreference(root)
	}
	if err != nil {
		return err
	}
	if err := rememberVerifiedDashboard(root, previous.Fork); err != nil {
		return err
	}
	if dir, err := dashboardUI(root); err == nil && dir != previous.Fork {
		if err := rememberVerifiedDashboard(root, dir); err != nil {
			return err
		}
	}
	data, err := json.Marshal(previous)
	if err != nil {
		return err
	}
	journal := filepath.Join(root, dashboardPreferenceFile)
	// Keep the previous snapshot authoritative until both files understood by
	// older releases have been updated. The wrapper serializes readers and writers.
	if err := writeDashboardState(journal, string(data)); err != nil {
		return err
	}
	if err := publishDashboardPreference(root, pref); err != nil {
		if restoreErr := publishDashboardPreference(root, previous); restoreErr != nil {
			return fmt.Errorf("%w (restoring the previous dashboard preference: %v)", err, restoreErr)
		}
		return err
	}
	return nil
}

func publishDashboardPreference(root string, pref dashboardPreference) error {
	if err := writeDashboardState(filepath.Join(root, dashboardLegacyURL), pref.URL+"\n"); err != nil {
		return err
	}
	fork := filepath.Join(root, dashboardLegacyFork)
	if pref.Fork != "" || pref.LegacyForkMarker {
		if err := writeDashboardState(fork, pref.Fork); err != nil {
			return err
		}
	} else if err := os.Remove(fork); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Remove(filepath.Join(root, dashboardPreferenceFile))
}

func activeDashboardFork(root string, pref dashboardPreference) string {
	if pref.Fork != "" {
		dir, err := dashboardUI(root)
		if err == nil && pref.Fork == dir && verifiedDashboard(root, dir) {
			return dashboardDirectory
		}
	}
	return ""
}

type dashboardRemoval struct {
	dir    string
	target string
}

func removableDashboard(root string, pref dashboardPreference) (dashboardRemoval, error) {
	// A custom URL can serve these files through a reverse proxy.
	if pref.Fork != "" || pref.URL != "" || pref.LegacyForkMarker {
		return dashboardRemoval{}, fmt.Errorf("switch to the core dashboard before removing Desonator Zashboard")
	}
	active, err := dashboardUI(root)
	if err != nil {
		return dashboardRemoval{}, err
	}
	realActive, err := filepath.EvalSymlinks(active)
	if err != nil {
		return dashboardRemoval{}, err
	}
	if _, err := filepath.EvalSymlinks(filepath.Join(realActive, "index.html")); err != nil {
		return dashboardRemoval{}, fmt.Errorf("cannot verify the active core dashboard")
	}

	entries, err := os.ReadDir(root)
	if err != nil {
		return dashboardRemoval{}, err
	}
	var locations, currentLocations []dashboardLocation
	records := make(map[string]bool)
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".luci-dashboard-trust-") || !strings.HasSuffix(entry.Name(), ".path") {
			continue
		}
		records[entry.Name()] = true
		if !entry.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, entry.Name()))
		var location dashboardLocation
		if err == nil && json.Unmarshal(data, &location) == nil &&
			filepath.IsAbs(location.Dir) && filepath.Clean(location.Dir) == location.Dir &&
			filepath.IsAbs(location.RealDir) && filepath.Clean(location.RealDir) == location.RealDir &&
			entry.Name() == filepath.Base(dashboardTrustPath(root, location.Dir))+".path" {
			if location.RealDir == realActive {
				currentLocations = append(currentLocations, location)
			} else {
				locations = append(locations, location)
			}
		}
	}
	// The bundled location is also known for installations predating the path records.
	bundled := filepath.Join(root, "ui")
	if bundled != active && !records[filepath.Base(dashboardTrustPath(root, bundled))+".path"] {
		locations = append(locations, dashboardLocation{Dir: bundled, RealDir: bundled})
	}
	if !records[filepath.Base(dashboardTrustPath(root, active))+".path"] {
		currentLocations = append(currentLocations, dashboardLocation{Dir: active, RealDir: realActive})
	}
	locations = append(locations, currentLocations...)
	var blocked error
	for _, location := range locations {
		realDir, err := filepath.EvalSymlinks(location.RealDir)
		if err != nil {
			if !os.IsNotExist(err) {
				blocked = err
			}
			continue
		}
		if realDir != location.RealDir {
			continue
		}
		target := filepath.Join(realDir, dashboardDirectory)
		if !verifiedDashboardAt(root, location.Dir, target) {
			continue
		}
		if err := checkDashboardReferences(realActive, target); err != nil {
			blocked = err
			continue
		}
		if realDir != realActive {
			if err := checkDashboardReferences(realDir, target); err != nil {
				blocked = err
				continue
			}
		}
		return dashboardRemoval{dir: location.Dir, target: target}, nil
	}
	if blocked != nil {
		return dashboardRemoval{}, blocked
	}
	return dashboardRemoval{}, fmt.Errorf("no unmodified downloaded Desonator Zashboard was found")
}

func checkDashboardReferences(dir, target string) error {
	protected := fmt.Errorf("a core dashboard uses this directory")
	if dashboardPathWithin(target, dir) {
		return protected
	}
	return filepath.WalkDir(dir, func(name string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if name == target {
			return filepath.SkipDir
		}
		if entry.Type()&os.ModeSymlink == 0 {
			return nil
		}
		resolved, err := filepath.EvalSymlinks(name)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if dashboardPathWithin(target, resolved) || dashboardPathWithin(resolved, target) {
			return protected
		}
		if !dashboardPathWithin(dir, resolved) {
			info, err := os.Stat(resolved)
			if err != nil {
				return err
			}
			if info.IsDir() {
				return fmt.Errorf("cannot verify dashboard references through an external directory")
			}
		}
		return nil
	})
}

func dashboardPathWithin(parent, name string) bool {
	relative, err := filepath.Rel(parent, name)
	return err == nil && filepath.IsLocal(relative)
}

func runDashboard(root string, args []string) error {
	return runDashboardAction(root, args, downloadDashboardArchive)
}

func runDashboardAction(root string, args []string, download func() ([]byte, error)) error {
	if len(args) == 2 && args[0] == "select" {
		value, ok := strings.CutPrefix(args[1], "url:")
		if !ok || len(value) > 4096 || strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("invalid dashboard launch URL")
		}
		if value != "" {
			u, err := url.Parse(value)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
				return fmt.Errorf("invalid dashboard launch URL")
			}
		}
		return saveDashboardPreference(root, dashboardPreference{URL: value})
	}
	if len(args) != 1 {
		return fmt.Errorf("expected a dashboard action")
	}
	if args[0] == "controllers" {
		config, err := readDashboardConfig(root)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Enabled bool `json:"enabled"`
			dashboardConfig
		}{Enabled: config.UI != "", dashboardConfig: config})
	}
	pref, err := readDashboardPreference(root)
	if err != nil {
		return err
	}
	switch args[0] {
	case "sync-preferences":
		if err := rememberVerifiedDashboard(root, pref.Fork); err != nil {
			return err
		}
		if dir, err := dashboardUI(root); err == nil && dir != pref.Fork {
			if err := rememberVerifiedDashboard(root, dir); err != nil {
				return err
			}
		}
		if _, err := os.Lstat(filepath.Join(root, dashboardPreferenceFile)); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return err
		}
		return publishDashboardPreference(root, pref)
	case "preferences":
		return json.NewEncoder(os.Stdout).Encode(struct {
			URL       string `json:"url"`
			Directory string `json:"directory"`
		}{URL: pref.URL, Directory: activeDashboardFork(root, pref)})
	case "status":
		if directory := activeDashboardFork(root, pref); directory != "" {
			fmt.Println(directory)
		}
		return nil
	case "removable":
		if _, err := removableDashboard(root, pref); err == nil {
			fmt.Println("yes")
		}
		return nil
	case "remove":
		removal, err := removableDashboard(root, pref)
		if err != nil {
			return err
		}
		if err := os.RemoveAll(removal.target); err != nil {
			return err
		}
		trust := dashboardTrustPath(root, removal.dir)
		for _, file := range []string{trust, trust + ".path"} {
			if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "dashboard removed, but trust marker cleanup failed: %v\n", err)
			}
		}
		return nil
	case "default":
		pref.Fork = ""
		pref.LegacyForkMarker = false
		return saveDashboardPreference(root, pref)
	case "fork":
		dir, err := dashboardUI(root)
		if err != nil {
			return err
		}
		if !verifiedDashboard(root, dir) {
			data, err := download()
			if err != nil {
				return err
			}
			if err := installDashboardArchive(root, dir, data, dashboardDigest); err != nil {
				return err
			}
		}
		current, err := dashboardUI(root)
		if err != nil || current != dir {
			return fmt.Errorf("the active dashboard directory changed during installation")
		}
		pref.Fork = dir
		pref.LegacyForkMarker = false
		return saveDashboardPreference(root, pref)
	default:
		return fmt.Errorf("unknown dashboard action")
	}
}
