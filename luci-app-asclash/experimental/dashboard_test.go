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
	if pref, err := readDashboardPreference(root); err != nil || pref.Fork != ui {
		t.Fatalf("fork preference = %+v, error = %v", pref, err)
	}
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
	if pref, err := readDashboardPreference(root); err != nil || pref.Fork != "" {
		t.Fatalf("fork preference remains after switching back: %+v, %v", pref, err)
	}
}

func TestDashboardRemovePreservesActivePanel(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "ui")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, dashboardDirectory)
	if err := os.Mkdir(target, 0755); err != nil {
		t.Fatal(err)
	}
	config := []byte("external-ui: ui\n")
	active := []byte("core dashboard")
	pinned := []byte("downloaded Zashboard")
	index := filepath.Join(dir, "index.html")
	pinnedIndex := filepath.Join(target, "index.html")
	pref := filepath.Join(root, ".luci-dashboard-fork")
	custom := filepath.Join(root, ".luci-dashboard-url")
	trust := dashboardTrustPath(root, dir)
	dashboardTestWrite(t, filepath.Join(root, "config.yaml"), config)
	dashboardTestWrite(t, index, active)
	dashboardTestWrite(t, pinnedIndex, pinned)
	hash, err := dashboardTreeHash(target)
	if err != nil {
		t.Fatal(err)
	}
	dashboardTestWrite(t, trust, []byte(hash))
	dashboardTestWrite(t, pref, []byte(dir))
	remove := func() error { return runDashboard(root, []string{"remove"}) }
	if remove() == nil {
		t.Fatal("active fork removed")
	}
	dashboardTestRead(t, pinnedIndex, pinned)
	if err := os.Remove(pref); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"empty", "dangling"} {
		if marker == "empty" {
			dashboardTestWrite(t, pref, nil)
		} else if err := os.Symlink(filepath.Join(root, "missing"), pref); err != nil {
			t.Fatal(err)
		}
		if err := remove(); err == nil {
			t.Fatalf("removed fork with %s legacy marker", marker)
		}
		dashboardTestRead(t, pinnedIndex, pinned)
		if err := os.Remove(pref); err != nil {
			t.Fatal(err)
		}
	}
	customURL := []byte("https://custom.example/panel\n")
	dashboardTestWrite(t, custom, customURL)
	if remove() == nil {
		t.Fatal("removed fork while a custom dashboard could reference it")
	}
	dashboardTestRead(t, custom, customURL)
	if err := runDashboard(root, []string{"select", "url:"}); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "assets")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if remove() == nil {
		t.Fatal("removed fork referenced by the core dashboard")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	dashboardTestWrite(t, pinnedIndex, []byte("changed"))
	if remove() == nil {
		t.Fatal("modified fork removed")
	}
	dashboardTestWrite(t, pinnedIndex, pinned)
	if err := os.Symlink("missing.css", filepath.Join(dir, "unused.css")); err != nil {
		t.Fatal(err)
	}
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{target, trust} {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Fatalf("downloaded files remain: %s: %v", name, err)
		}
	}
	dashboardTestRead(t, index, active)
	dashboardTestRead(t, custom, []byte("\n"))
	dashboardTestRead(t, filepath.Join(root, "config.yaml"), config)
	if remove() == nil {
		t.Fatal("second removal unexpectedly succeeded")
	}

	t.Run("trust cleanup denied", func(t *testing.T) {
		if err := os.Mkdir(target, 0755); err != nil {
			t.Fatal(err)
		}
		dashboardTestWrite(t, pinnedIndex, pinned)
		hash, err := dashboardTreeHash(target)
		if err != nil {
			t.Fatal(err)
		}
		dashboardTestWrite(t, trust, []byte(hash))
		if err := os.Chmod(root, 0500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(root, 0700)
		if err := os.Remove(trust); err == nil {
			t.Skip("test requires an account subject to directory write permissions")
		} else if !os.IsPermission(err) {
			t.Fatal(err)
		}
		if err := remove(); err != nil {
			t.Fatalf("removal failed after deleting the fork: %v", err)
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("fork remains after removal: %v", err)
		}
		dashboardTestRead(t, trust, []byte(hash))
		dashboardTestRead(t, index, active)
		if verifiedDashboard(root, dir) {
			t.Fatal("stale trust marker verified a missing fork")
		}
	})
}

func TestDashboardSelectionFailedRenameKeepsLegacyPreferences(t *testing.T) {
	root := t.TempDir()
	oldURL := "https://old.example/panel"
	oldFork := filepath.Join(root, "ui")
	legacyURL := filepath.Join(root, ".luci-dashboard-url")
	legacyFork := filepath.Join(root, ".luci-dashboard-fork")
	dashboardTestWrite(t, legacyURL, []byte(oldURL+"\n"))
	dashboardTestWrite(t, legacyFork, []byte(oldFork))
	want := dashboardPreference{URL: oldURL, Fork: oldFork}
	if got, err := readDashboardPreference(root); err != nil || got != want {
		t.Fatalf("legacy preference = %+v, error = %v", got, err)
	}

	state := filepath.Join(root, dashboardPreferenceFile)
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	selectURL := []string{"select", "url:https://new.example/panel"}
	if err := runDashboard(root, selectURL); err == nil {
		t.Fatal("rename over a directory unexpectedly succeeded")
	}
	dashboardTestRead(t, legacyURL, []byte(oldURL+"\n"))
	dashboardTestRead(t, legacyFork, []byte(oldFork))
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 3 {
		t.Fatalf("temporary state leaked: %v, %v", entries, err)
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if err := runDashboard(root, selectURL); err != nil {
		t.Fatal(err)
	}
	want = dashboardPreference{URL: "https://new.example/panel"}
	if got, err := readDashboardPreference(root); err != nil || got != want {
		t.Fatalf("committed preference = %+v, error = %v", got, err)
	}
	if err := runDashboard(root, []string{"select", "url:invalid"}); err == nil {
		t.Fatal("invalid replacement accepted")
	}
	if got, err := readDashboardPreference(root); err != nil || got != want {
		t.Fatalf("preference after invalid replacement = %+v, error = %v", got, err)
	}
}

func TestDashboardSelectionWriteFailurePreservesCommittedPreferences(t *testing.T) {
	root := t.TempDir()
	want := dashboardPreference{URL: "https://old.example/panel", Fork: filepath.Join(root, "ui")}
	if err := saveDashboardPreference(root, want); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(root, 0700)
	if file, err := os.CreateTemp(root, "probe-"); err == nil {
		file.Close()
		os.Remove(file.Name())
		t.Skip("test requires an account subject to directory write permissions")
	}
	if err := runDashboard(root, []string{"select", "url:https://new.example/panel"}); err == nil {
		t.Fatal("write to read-only directory unexpectedly succeeded")
	}
	if got, err := readDashboardPreference(root); err != nil || got != want {
		t.Fatalf("preference after write failure = %+v, error = %v", got, err)
	}
}

func TestDashboardRejectsIncompletePreferences(t *testing.T) {
	root := t.TempDir()
	for _, state := range []string{"null", "{}", `{"url":"","fork":null}`} {
		dashboardTestWrite(t, filepath.Join(root, dashboardPreferenceFile), []byte(state))
		if err := runDashboard(root, []string{"remove"}); err == nil {
			t.Fatalf("accepted incomplete preference %q", state)
		}
		if _, err := readDashboardPreference(root); err == nil {
			t.Fatalf("read incomplete preference %q", state)
		}
		if err := runDashboard(root, []string{"select", "url:"}); err != nil {
			t.Fatalf("could not recover from incomplete preference %q: %v", state, err)
		}
	}
}

func TestDashboardConfigParsesYAML(t *testing.T) {
	for _, yaml := range []string{
		"{external-ui: ui, external-controller: ':9090', external-controller-tls: '[::]:9443'}",
		"\"external-ui\": ui\n'external-controller': ':9090'\nexternal-controller-tls: '[::]:9443'\n",
		"dashboard: &dashboard {external-ui: ui, external-controller: ':9090', external-controller-tls: '[::]:9443'}\n<<: *dashboard\n",
	} {
		root := t.TempDir()
		dashboardTestWrite(t, filepath.Join(root, "config.yaml"), []byte(yaml))
		got, err := readDashboardConfig(root)
		want := dashboardConfig{UI: "ui", Controller: ":9090", TLS: "[::]:9443"}
		if err != nil || got != want {
			t.Fatalf("config for %q = %+v, error = %v", yaml, got, err)
		}
	}
}

func TestDashboardSelectionSurvivesDowngradeAndReupgrade(t *testing.T) {
	root := t.TempDir()
	journal := filepath.Join(root, dashboardPreferenceFile)
	urlFile := filepath.Join(root, dashboardLegacyURL)
	forkFile := filepath.Join(root, dashboardLegacyFork)
	const oldURL = "https://old.example/"
	const customURL = "https://current.example/"
	dashboardTestWrite(t, urlFile, []byte(oldURL+"\n"))
	dashboardTestWrite(t, journal, []byte(`{"url":"https://current.example/","fork":"/opt/clash/ui"}`))
	if err := runDashboard(root, []string{"sync-preferences"}); err != nil {
		t.Fatal(err)
	}
	dashboardTestRead(t, urlFile, []byte(customURL+"\n"))
	dashboardTestRead(t, forkFile, []byte("/opt/clash/ui"))
	for _, url := range []string{customURL, ""} {
		if err := runDashboard(root, []string{"select", "url:" + url}); err != nil {
			t.Fatal(err)
		}
		dashboardTestRead(t, urlFile, []byte(url+"\n"))
		for _, name := range []string{forkFile, journal} {
			if _, err := os.Lstat(name); !os.IsNotExist(err) {
				t.Fatalf("unexpected state at %s: %v", name, err)
			}
		}
	}
	// The old binary changes only the files it understands.
	dashboardTestWrite(t, urlFile, []byte(oldURL+"\n"))
	if got, err := readDashboardPreference(root); err != nil || got != (dashboardPreference{URL: oldURL}) {
		t.Fatalf("preference after re-upgrade = %+v, error = %v", got, err)
	}
}

func TestDashboardRemovesVerifiedForkFromPreviousUIDirectory(t *testing.T) {
	root := t.TempDir()
	oldUI := filepath.Join(root, "previous")
	newUI := filepath.Join(root, "current")
	alias := filepath.Join(root, "previous-alias")
	target := filepath.Join(oldUI, dashboardDirectory)
	for _, dir := range []string{target, newUI} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(oldUI, alias); err != nil {
		t.Fatal(err)
	}
	oldIndex := filepath.Join(oldUI, "index.html")
	newIndex := filepath.Join(newUI, "index.html")
	forkIndex := filepath.Join(target, "index.html")
	dashboardTestWrite(t, oldIndex, []byte("previous core"))
	dashboardTestWrite(t, newIndex, []byte("current core"))
	dashboardTestWrite(t, forkIndex, []byte("downloaded Zashboard"))
	hash, err := dashboardTreeHash(target)
	if err != nil {
		t.Fatal(err)
	}
	trust := dashboardTrustPath(root, alias)
	dashboardTestWrite(t, trust, []byte(hash))
	dashboardTestWrite(t, filepath.Join(root, dashboardLegacyFork), []byte(alias))
	dashboardTestWrite(t, filepath.Join(root, "config.yaml"), []byte("external-ui: current\n"))
	if err := runDashboard(root, []string{"select", "url:"}); err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(trust + ".path")
	if err != nil {
		t.Fatal(err)
	}

	remove := func() error { return runDashboard(root, []string{"remove"}) }
	for _, core := range []string{newUI, oldUI} {
		link := filepath.Join(core, "fork-assets")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := remove(); err == nil {
			t.Fatalf("removed fork referenced by %s", core)
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
	shared := t.TempDir()
	if err := os.Symlink(target, filepath.Join(shared, "fork-assets")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(newUI, "shared")
	if err := os.Symlink(shared, link); err != nil {
		t.Fatal(err)
	}
	if err := remove(); err == nil {
		t.Fatal("removed fork referenced through an external directory")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	dashboardTestWrite(t, trust+".path", []byte(fmt.Sprintf(`{"Dir":%q,"RealDir":%q}`, newUI, oldUI)))
	if err := remove(); err == nil {
		t.Fatal("accepted mismatched path record")
	}
	dashboardTestWrite(t, trust+".path", record)
	dashboardTestWrite(t, forkIndex, []byte("modified copy"))
	if err := remove(); err == nil {
		t.Fatal("removed a modified fork from the previous directory")
	}
	dashboardTestWrite(t, forkIndex, []byte("downloaded Zashboard"))
	replacement := filepath.Join(newUI, dashboardDirectory)
	if err := os.Mkdir(replacement, 0755); err != nil {
		t.Fatal(err)
	}
	replacementIndex := filepath.Join(replacement, "index.html")
	dashboardTestWrite(t, replacementIndex, []byte("downloaded Zashboard"))
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(newUI, alias); err != nil {
		t.Fatal(err)
	}
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{target, trust, trust + ".path"} {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatalf("old installation state remains at %s: %v", name, err)
		}
	}
	dashboardTestRead(t, oldIndex, []byte("previous core"))
	dashboardTestRead(t, newIndex, []byte("current core"))
	dashboardTestRead(t, replacementIndex, []byte("downloaded Zashboard"))
}

func TestDashboardSelectionRestoresLegacyURLWhenMarkerUpdateFails(t *testing.T) {
	root := t.TempDir()
	urlFile := filepath.Join(root, dashboardLegacyURL)
	forkFile := filepath.Join(root, dashboardLegacyFork)
	journal := filepath.Join(root, dashboardPreferenceFile)
	old := []byte(`{"url":"https://old.example/","fork":""}`)
	dashboardTestWrite(t, journal, old)
	if err := os.Mkdir(forkFile, 0700); err != nil {
		t.Fatal(err)
	}
	obstruction := filepath.Join(forkFile, "keep")
	dashboardTestWrite(t, obstruction, []byte("keep"))
	args := []string{"select", "url:https://new.example/"}
	if err := runDashboard(root, args); err == nil {
		t.Fatal("updated preferences despite the blocked fork marker")
	}
	dashboardTestRead(t, urlFile, []byte("https://old.example/\n"))
	dashboardTestRead(t, journal, old)
	dashboardTestRead(t, obstruction, []byte("keep"))
	if err := os.Remove(obstruction); err != nil {
		t.Fatal(err)
	}
	if err := runDashboard(root, args); err != nil {
		t.Fatal(err)
	}
	dashboardTestRead(t, urlFile, []byte("https://new.example/\n"))
	if _, err := os.Lstat(journal); !os.IsNotExist(err) {
		t.Fatalf("journal was not committed: %v", err)
	}
}
