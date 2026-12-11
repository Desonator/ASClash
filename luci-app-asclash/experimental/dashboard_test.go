//go:build listparser

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDashboardConfigParsesYAML(t *testing.T) {
	for _, yaml := range []string{
		"{external-ui: ui, external-controller: ':9090', external-controller-tls: '[::]:9443'}",
		"\"external-ui\": ui\n'external-controller': ':9090'\nexternal-controller-tls: '[::]:9443'\n",
		"dashboard: &dashboard {external-ui: ui, external-controller: ':9090', external-controller-tls: '[::]:9443'}\n<<: *dashboard\n",
	} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "config.yaml"), []byte(yaml), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := readDashboardConfig(root)
		want := dashboardConfig{UI: "ui", Controller: ":9090", TLS: "[::]:9443"}
		if err != nil || got != want {
			t.Fatalf("config for %q = %+v, error = %v", yaml, got, err)
		}
	}
}

func TestDashboardRejectsFormerManagementActions(t *testing.T) {
	root := t.TempDir()
	for _, args := range [][]string{
		nil, {"preferences"}, {"fork"}, {"remove"}, {"remove", "copy-id"},
		{"select", "url:https://example.com/"}, {"sync-preferences"}, {"controllers", "extra"},
	} {
		if err := runDashboard(root, args); err == nil {
			t.Fatalf("accepted unsupported arguments %q", args)
		}
	}
}
