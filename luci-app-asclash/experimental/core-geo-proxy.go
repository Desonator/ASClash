//go:build listparser

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

type geoAssetProxy struct {
	ctx       context.Context
	cancel    context.CancelFunc
	stop      context.CancelFunc
	transport *http.Transport
	client    *http.Client
	childDone chan struct{}
	lock      *os.File
	home      string
}

func (p *geoAssetProxy) close() {
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
	if p.cancel != nil {
		p.cancel()
	}
	if p.childDone != nil {
		<-p.childDone
	}
	if p.home != "" {
		_ = os.RemoveAll(p.home)
	}
	if p.stop != nil {
		p.stop()
	}
	if p.lock != nil {
		_ = p.lock.Close()
	}
}

func (p *geoAssetProxy) fetch(client *http.Client, asset coreAsset, cache string) error {
	for {
		err := fetchCoreAsset(p.ctx, client, asset, cache)
		if p.childDone == nil || !errors.Is(err, errCoreAssetUnavailable) {
			return err
		}
		select {
		case <-p.ctx.Done():
			return err
		case <-p.childDone:
			return errors.New("temporary Mihomo exited during geo download")
		case <-time.After(time.Second):
		}
	}
}

func (p *geoAssetProxy) clientFor(root, stage string, config []byte) (*http.Client, error) {
	if p.client != nil {
		return p.client, nil
	}
	signals, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	p.stop = stop
	p.ctx, p.cancel = context.WithTimeout(signals, 60*time.Second)
	pid, err := geoRunningCore(p.ctx)
	if err != nil {
		return nil, err
	}
	var endpoint *url.URL
	if pid > 0 {
		active, err := os.ReadFile(filepath.Join(root, "config.yaml"))
		if err != nil {
			return nil, err
		}
		endpoint, err = geoExistingProxy(pid, active)
		if err != nil {
			return nil, err
		}
	} else {
		p.lock, err = os.OpenFile(filepath.Join(root, ".asclash-geo-bootstrap.flock"), os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return nil, err
		}
		lock := exec.CommandContext(p.ctx, "flock", "-n", "3")
		lock.ExtraFiles = []*os.File{p.lock}
		if err := lock.Run(); err != nil {
			return nil, errors.New("another geo bootstrap is in progress")
		}
		pid, err := geoRunningCore(p.ctx)
		if err != nil {
			return nil, err
		}
		if pid != 0 {
			return nil, errors.New("Mihomo started while preparing geo bootstrap")
		}
		endpoint, err = p.startTemporaryCore(root, stage, config)
		if err != nil {
			return nil, err
		}
	}
	p.transport = http.DefaultTransport.(*http.Transport).Clone()
	p.transport.Proxy = http.ProxyURL(endpoint)
	p.client = &http.Client{Transport: p.transport, Timeout: 15 * time.Second}
	return p.client, nil
}

func geoRunningCore(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ubus", "call", "service", "list", `{"name":"clash"}`).Output()
	if err != nil {
		return 0, errors.New("could not confirm whether Mihomo is running")
	}
	var status map[string]struct {
		Instances map[string]struct {
			Running bool            `json:"running"`
			PID     int             `json:"pid"`
			Respawn json.RawMessage `json:"respawn"`
		} `json:"instances"`
	}
	if err := json.Unmarshal(out, &status); err != nil || status == nil {
		return 0, errors.New("could not read Mihomo process state")
	}
	pid := 0
	for _, instance := range status["clash"].Instances {
		if instance.Running {
			if instance.PID <= 0 {
				return 0, errors.New("running Mihomo instance has no process ID")
			}
			if pid != 0 && pid != instance.PID {
				return 0, errors.New("multiple Mihomo instances are running")
			}
			pid = instance.PID
		} else if len(instance.Respawn) != 0 && string(instance.Respawn) != "null" {
			return 0, errors.New("Mihomo has a pending restart")
		}
	}
	return pid, nil
}

func geoOwnsTCPListener(pid, port int) bool {
	proc := filepath.Join("/proc", strconv.Itoa(pid))
	files, err := os.ReadDir(filepath.Join(proc, "fd"))
	if err != nil {
		return false
	}
	sockets := make(map[string]bool, len(files))
	for _, file := range files {
		target, err := os.Readlink(filepath.Join(proc, "fd", file.Name()))
		if err == nil && strings.HasPrefix(target, "socket:[") {
			sockets[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] = true
		}
	}
	portHex := fmt.Sprintf(":%04X", port)
	for _, name := range []string{"tcp", "tcp6"} {
		data, err := os.ReadFile(filepath.Join(proc, "net", name))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[3] != "0A" || !sockets[fields[9]] {
				continue
			}
			for _, address := range []string{"00000000", "0100007F", "00000000000000000000000000000000"} {
				if fields[1] == address+portHex {
					return true
				}
			}
		}
	}
	return false
}

func geoExistingProxy(pid int, config []byte) (*url.URL, error) {
	root, err := sourceYAMLMapping(config)
	if err != nil {
		return nil, err
	}
	for _, field := range []struct{ key, scheme string }{
		{"mixed-port", "http"}, {"port", "http"}, {"socks-port", "socks5h"},
	} {
		port, _ := strconv.Atoi(coreAssetScalar(root, field.key))
		if port < 1 || port > 65535 || !geoOwnsTCPListener(pid, port) {
			continue
		}
		endpoint := &url.URL{Scheme: field.scheme, Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
		if auth := sourceYAMLField(root, "authentication"); auth != nil {
			var entries []string
			if auth.Decode(&entries) == nil && len(entries) > 0 {
				if user, password, ok := strings.Cut(entries[0], ":"); ok {
					endpoint.User = url.UserPassword(user, password)
				}
			}
		}
		return endpoint, nil
	}
	return nil, errors.New("running Mihomo has no verified local HTTP or SOCKS proxy listener")
}

func geoBootstrapConfig(root, home string, config []byte, port int, auth string) ([]byte, error) {
	var source struct {
		Proxies   []map[string]any          `yaml:"proxies"`
		Providers map[string]map[string]any `yaml:"proxy-providers"`
	}
	if err := yaml.Unmarshal(config, &source); err != nil {
		return nil, errors.New("could not read proxy bootstrap configuration")
	}
	group := map[string]any{"name": "ASClash-Geo-Bootstrap", "type": "fallback", "url": "https://www.gstatic.com/generate_204", "interval": 300, "lazy": true}
	var names, use []string
	for _, proxy := range source.Proxies {
		if name, ok := proxy["name"].(string); ok && name != "" {
			names = append(names, name)
		}
	}
	providers := make(map[string]map[string]any)
	for name, provider := range source.Providers {
		kind, _ := provider["type"].(string)
		if kind != "http" && kind != "file" {
			continue
		}
		original, _ := provider["path"].(string)
		path := filepath.Join("providers", coreAssetHash(name)+".yaml")
		if original != "" {
			if !filepath.IsAbs(original) {
				original = filepath.Join(root, original)
			}
			if relative, err := filepath.Rel(root, original); err == nil &&
				strings.HasPrefix(relative, "proxy_providers"+string(os.PathSeparator)) && coreAssetAvailable(original) {
				if err := coreAssetCopy(filepath.Join(home, path), original); err != nil {
					return nil, err
				}
			}
		}
		if kind == "file" && !coreAssetAvailable(filepath.Join(home, path)) {
			continue
		}
		provider["path"] = path
		provider["health-check"] = map[string]bool{"enable": false}
		delete(provider, "proxy")
		providers[name] = provider
		use = append(use, name)
	}
	if len(names) == 0 && len(use) == 0 {
		return nil, errors.New("no proxy nodes or subscriptions available to preload geo databases")
	}
	if len(names) > 0 {
		group["proxies"] = names
	}
	if len(use) > 0 {
		group["use"] = use
	}
	return yaml.Marshal(map[string]any{
		"mode": "rule", "mixed-port": port, "allow-lan": false, "bind-address": "127.0.0.1",
		"authentication": []string{auth}, "routing-mark": 2,
		"proxies": source.Proxies, "proxy-providers": providers, "proxy-groups": []any{group},
		"rules": []string{"MATCH,ASClash-Geo-Bootstrap"},
	})
}

func (p *geoAssetProxy) startTemporaryCore(root, stage string, config []byte) (*url.URL, error) {
	home, err := os.MkdirTemp(stage, "geo-bootstrap-")
	if err != nil {
		return nil, err
	}
	p.home = home
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	password := filepath.Base(home)
	data, err := geoBootstrapConfig(root, home, config, port, "asclash:"+password)
	listener.Close()
	if err != nil {
		return nil, err
	}
	if err := writeSourceBytes(filepath.Join(home, "config.yaml"), data); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(p.ctx, filepath.Join(root, "bin", "clash"), "-d", home)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1", "GOGC=25")
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p.childDone = make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(p.childDone)
	}()
	timer := time.NewTicker(200 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return nil, errors.New("temporary Mihomo did not become ready")
		case <-p.childDone:
			return nil, errors.New("temporary Mihomo exited during bootstrap")
		case <-timer.C:
			if geoOwnsTCPListener(cmd.Process.Pid, port) {
				return &url.URL{
					Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
					User: url.UserPassword("asclash", password),
				}, nil
			}
		}
	}
}
