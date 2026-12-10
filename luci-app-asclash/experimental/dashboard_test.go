//go:build listparser

package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func dashboardTestWrite(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func dashboardTestRead(t *testing.T, name string, expected []byte) {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(data, expected) {
		t.Fatalf("%s changed or missing: %v", name, err)
	}
}

func TestDashboardCorruptArchiveKeepsWorkingPanel(t *testing.T) {
	root := t.TempDir()
	ui := filepath.Join(root, "ui")
	if err := os.Mkdir(ui, 0755); err != nil {
		t.Fatal(err)
	}
	config := []byte("external-ui: './ui'\nexternal-ui-name: legacy\nexternal-ui-url: https://example.com/panel.zip\n")
	custom := []byte("https://example.com/dashboard/#/custom\n")
	index := []byte("working original panel")
	dashboardTestWrite(t, filepath.Join(root, "config.yaml"), config)
	dashboardTestWrite(t, filepath.Join(root, ".luci-dashboard-url"), custom)
	dashboardTestWrite(t, filepath.Join(ui, "index.html"), index)
	err := runDashboardAction(root, []string{"fork"}, func() ([]byte, error) {
		return []byte("damaged ZIP"), nil
	})
	if err == nil {
		t.Fatal("damaged ZIP was accepted")
	}
	dashboardTestRead(t, filepath.Join(root, "config.yaml"), config)
	dashboardTestRead(t, filepath.Join(root, ".luci-dashboard-url"), custom)
	dashboardTestRead(t, filepath.Join(ui, "index.html"), index)
	for _, name := range []string{filepath.Join(ui, dashboardDirectory), filepath.Join(root, ".luci-dashboard-fork")} {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatalf("unexpected change to %s: %v", name, err)
		}
	}
}

func TestDashboardRejectsTraversalAndPreservesDestination(t *testing.T) {
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	for _, name := range []string{"dist/index.html", "dist/../escape"} {
		entry, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte("test")); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, dashboardDirectory)
	if err := os.Mkdir(target, 0755); err != nil {
		t.Fatal(err)
	}
	original := []byte("user assets")
	dashboardTestWrite(t, filepath.Join(target, "index.html"), original)
	if err := installDashboardArchive(dir, dir, buffer.Bytes(), fmt.Sprintf("%x", sha256.Sum256(buffer.Bytes()))); err == nil {
		t.Fatal("traversal entry accepted")
	}
	dashboardTestRead(t, filepath.Join(target, "index.html"), original)
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatalf("staging files leaked: %v %v", files, err)
	}
}

func TestDashboardPinnedRelease(t *testing.T) {
	fixture := os.Getenv("ASCLASH_DASHBOARD_ZIP")
	if fixture == "" {
		t.Skip("set ASCLASH_DASHBOARD_ZIP to the published archive")
	}
	zipData, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	ui := filepath.Join(root, "custom")
	if err := os.Mkdir(ui, 0755); err != nil {
		t.Fatal(err)
	}
	dashboardTestWrite(t, filepath.Join(root, "config.yaml"), []byte("external-ui: custom\n"))
	dashboardTestWrite(t, filepath.Join(ui, "index.html"), []byte("original panel"))
	if err := runDashboardAction(root, []string{"fork"}, func() ([]byte, error) { return zipData, nil }); err != nil {
		t.Fatal(err)
	}
	dashboardTestRead(t, filepath.Join(root, ".luci-dashboard-fork"), []byte(ui))
	dashboardTestRead(t, filepath.Join(ui, "index.html"), []byte("original panel"))
	if !verifiedDashboard(root, ui) {
		t.Fatal("trusted dashboard is missing")
	}
	dashboardTestWrite(t, filepath.Join(ui, dashboardDirectory, "index.html"), []byte("modified build"))
	if verifiedDashboard(root, ui) {
		t.Fatal("modified dashboard was trusted")
	}
	if err := runDashboard(root, []string{"default"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, ".luci-dashboard-fork")); !os.IsNotExist(err) {
		t.Fatal("fork preference remains after switching back")
	}
}
