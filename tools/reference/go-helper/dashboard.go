//go:build listparser

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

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

func runDashboard(root string, args []string) error {
	if len(args) != 1 || args[0] != "controllers" {
		return fmt.Errorf("expected the dashboard controllers action")
	}
	config, err := readDashboardConfig(root)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Enabled bool `json:"enabled"`
		dashboardConfig
	}{Enabled: config.UI != "", dashboardConfig: config})
}
