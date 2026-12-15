//go:build listparser

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const coreAssetDir = ".asclash-preload"

type coreAsset struct {
	Path, Cache, URL string
	Label, Legacy    string
	Headers          http.Header
	Geo              bool
}

type coreAssetSet struct {
	Rules        []string          `json:"rules"`
	PendingRules map[string]bool   `json:"pendingRules,omitempty"`
	Geo          map[string]string `json:"geo"`
	OwnedGeo     map[string]bool   `json:"ownedGeo,omitempty"`
}

var errCoreAssetUnavailable = errors.New("could not download asset")

func coreAssetHash(fields ...string) string {
	h := sha256.New()
	for _, field := range fields {
		fmt.Fprintf(h, "%d:%s", len(field), field)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func coreAssetScalar(node *yaml.Node, key string) string {
	value := sourceYAMLField(node, key)
	if value == nil || value.Kind != yaml.ScalarNode {
		return ""
	}
	return value.Value
}

func collectCoreAssets(config []byte) ([]byte, []coreAsset, error) {
	root, err := sourceYAMLMapping(config)
	if err != nil {
		return nil, nil, err
	}
	var assets []coreAsset
	changed := false
	if providers := sourceYAMLField(root, "rule-providers"); providers != nil && providers.Kind == yaml.MappingNode {
		for i := 1; i < len(providers.Content); i += 2 {
			entry := providers.Content[i]
			if coreAssetScalar(entry, "type") != "http" {
				continue
			}
			headers := make(http.Header)
			if header := sourceYAMLField(entry, "header"); header != nil {
				if err := header.Decode(&headers); err != nil {
					return nil, nil, errors.New("invalid HTTP rule-provider headers")
				}
			}
			assetURL := coreAssetScalar(entry, "url")
			format := coreAssetScalar(entry, "format")
			headerKey, _ := json.Marshal(headers)
			key := coreAssetHash(assetURL, coreAssetScalar(entry, "behavior"), format, string(headerKey), coreAssetScalar(entry, "proxy"))
			suffix := ".yaml"
			switch format {
			case "text":
				suffix = ".txt"
			case "mrs":
				suffix = ".mrs"
			}
			path := filepath.Join(coreAssetDir, "rules", key+suffix)
			legacy := coreAssetScalar(entry, "path")
			if legacy != "./"+path {
				sourceReplaceField(entry, "path", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "./" + path})
				changed = true
			}
			assets = append(assets, coreAsset{
				Path: path, Cache: path, URL: assetURL, Label: "rule-provider " + providers.Content[i-1].Value,
				Legacy: legacy, Headers: headers,
			})
		}
	}
	geoip, geosite, asn := false, false, false
	var findGeo func(*yaml.Node)
	findGeo = func(node *yaml.Node) {
		if node == nil {
			return
		}
		if node.Kind == yaml.ScalarNode {
			value := strings.ToLower(node.Value)
			geoip = geoip || strings.Contains(value, "geoip,") || strings.HasPrefix(value, "geoip:")
			geosite = geosite || strings.Contains(value, "geosite,") || strings.HasPrefix(value, "geosite:")
			asn = asn || strings.Contains(value, "ip-asn,")
		}
		for _, child := range node.Content {
			findGeo(child)
		}
	}
	findGeo(sourceYAMLField(root, "rules"))
	findGeo(sourceYAMLField(root, "dns"))
	addGeo := func(field, name, upstream string) {
		assetURL := coreAssetScalar(sourceYAMLField(root, "geox-url"), field)
		if assetURL == "" {
			assetURL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/" + upstream
		}
		assets = append(assets, coreAsset{
			Path: name, Cache: filepath.Join(coreAssetDir, "geo", coreAssetHash(field, assetURL)),
			URL: assetURL, Label: name, Geo: true,
		})
	}
	if geosite {
		addGeo("geosite", "GeoSite.dat", "geosite.dat")
	}
	if geoip {
		if coreAssetScalar(root, "geodata-mode") == "true" {
			addGeo("geoip", "GeoIP.dat", "geoip.dat")
		} else {
			addGeo("mmdb", "geoip.metadb", "geoip.metadb")
		}
	}
	if asn {
		addGeo("asn", "ASN.mmdb", "GeoLite2-ASN.mmdb")
	}
	if changed {
		config, err = marshalSourceYAML(root)
	}
	return config, assets, err
}

func coreAssetAvailable(name string) bool {
	info, err := os.Lstat(name)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

func coreAssetCopy(dst, src string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return err
	}
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	file, err := os.Open(src)
	if err != nil {
		return err
	}
	defer file.Close()
	return writeListFile(dst, func(out *os.File) error {
		_, err := io.Copy(out, file)
		return err
	})
}

type coreAssetResponseReader struct {
	io.Reader
}

func (r coreAssetResponseReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil && err != io.EOF {
		return n, errCoreAssetUnavailable
	}
	return n, err
}

func fetchCoreAsset(ctx context.Context, client *http.Client, asset coreAsset, dest string) error {
	u, err := url.Parse(asset.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("invalid asset URL scheme or host")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return errors.New("invalid asset request")
	}
	request.Header = asset.Headers.Clone()
	response, err := client.Do(request)
	if err != nil {
		return errCoreAssetUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || strings.Contains(response.Header.Get("Content-Type"), "text/html") {
		return fmt.Errorf("%w: asset response rejected (HTTP %d)", errCoreAssetUnavailable, response.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return err
	}
	limit := int64(maxListBytes)
	if asset.Geo {
		limit *= 4
	}
	return writeListFile(dest, func(file *os.File) error {
		n, err := io.Copy(file, io.LimitReader(coreAssetResponseReader{response.Body}, limit+1))
		if err != nil {
			return err
		}
		if n == 0 {
			return errCoreAssetUnavailable
		}
		if n > limit {
			return errors.New("asset download incomplete or exceeds size limit")
		}
		return nil
	})
}

func readCoreAssetSet(path string) (coreAssetSet, error) {
	set := coreAssetSet{Geo: make(map[string]string)}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return set, nil
	}
	if err != nil {
		return set, err
	}
	err = json.Unmarshal(data, &set)
	return set, err
}

func prepareCoreAssets(root, candidate, settings, stage string) error {
	return prepareCoreAssetsWithProxy(root, candidate, settings, stage, nil)
}

func prepareCoreAssetsWithProxy(root, candidate, settings, stage string, proxy *geoAssetProxy) error {
	config, err := os.ReadFile(candidate)
	if err != nil {
		return err
	}
	original := config
	mode, err := os.ReadFile(settings)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	config, err = normalizeCoreMode(config, mode)
	if err != nil {
		return err
	}
	config, assets, err := collectCoreAssets(config)
	if err != nil {
		return err
	}
	current, err := readCoreAssetSet(filepath.Join(root, coreAssetDir, "active.json"))
	if err != nil {
		return err
	}
	legacy := make(map[string]string)
	if active, err := os.ReadFile(filepath.Join(root, "config.yaml")); err == nil {
		_, activeAssets, _ := collectCoreAssets(active)
		for _, asset := range activeAssets {
			path := asset.Legacy
			if !filepath.IsAbs(path) {
				path = filepath.Join(root, path)
			}
			relative, err := filepath.Rel(root, path)
			if err != nil || asset.Geo || !strings.HasPrefix(relative, "ruleset"+string(os.PathSeparator)) {
				continue
			}
			base, baseErr := filepath.EvalSymlinks(filepath.Join(root, "ruleset"))
			resolved, resolveErr := filepath.EvalSymlinks(path)
			if baseErr == nil && resolveErr == nil && strings.HasPrefix(resolved, base+string(os.PathSeparator)) {
				legacy[asset.Cache] = resolved
			}
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 25 * time.Second}
	if proxy != nil {
		defer proxy.close()
	}
	ruleCtx, cancelRules := context.WithTimeout(context.Background(), client.Timeout)
	defer cancelRules()
	next := coreAssetSet{Geo: make(map[string]string), PendingRules: make(map[string]bool)}
	for _, asset := range assets {
		if !asset.Geo {
			next.Rules = append(next.Rules, asset.Path)
		}
		cache := filepath.Join(root, asset.Cache)
		if asset.Geo && coreAssetAvailable(filepath.Join(root, asset.Path)) {
			switch current.Geo[asset.Path] {
			case asset.Cache:
				cache = filepath.Join(root, asset.Path)
			case "":
				if !coreAssetAvailable(cache) {
					if err := coreAssetCopy(cache, filepath.Join(root, asset.Path)); err != nil {
						return err
					}
				}
			}
		}
		if !coreAssetAvailable(cache) {
			if old := legacy[asset.Cache]; old != "" && coreAssetAvailable(old) {
				err = coreAssetCopy(cache, old)
			} else {
				ctx := ruleCtx
				if asset.Geo {
					ctx = context.Background()
				}
				err = fetchCoreAsset(ctx, client, asset, cache)
				if asset.Geo && proxy != nil && errors.Is(err, errCoreAssetUnavailable) {
					geoClient, proxyErr := proxy.clientFor(root, stage, original)
					if proxyErr != nil {
						return fmt.Errorf("preload %q: %w", asset.Label, proxyErr)
					}
					err = proxy.fetch(geoClient, asset, cache)
				}
			}
			if err != nil {
				if !asset.Geo && errors.Is(err, errCoreAssetUnavailable) {
					next.PendingRules[asset.Path] = true
					fmt.Fprintf(os.Stderr, "preload %q: %v; leaving download to Mihomo\n", asset.Label, err)
					continue
				}
				return fmt.Errorf("preload %q: %w", asset.Label, err)
			}
		}
		if err := coreAssetCopy(filepath.Join(stage, asset.Path), cache); err != nil {
			return err
		}
		if asset.Geo {
			next.Geo[asset.Path] = asset.Cache
		}
	}
	if err := writeSourceBytes(filepath.Join(stage, "config.yaml"), config); err != nil {
		return err
	}
	if err := writeSourceBytes(filepath.Join(stage, "original.yaml"), original); err != nil {
		return err
	}
	if err := writeSourceBytes(filepath.Join(stage, "settings"), mode); err != nil {
		return err
	}
	return writeListFile(filepath.Join(stage, "assets.json"), func(file *os.File) error {
		return json.NewEncoder(file).Encode(next)
	})
}

func runCoreAssets(args []string) error {
	if len(args) == 2 && args[0] == "check-live" {
		return checkLiveCoreAssets(args[1])
	}
	if len(args) == 5 && args[0] == "prepare" {
		return prepareCoreAssetsWithProxy(args[1], args[2], args[3], args[4], &geoAssetProxy{})
	}
	if len(args) == 3 {
		switch args[0] {
		case "activate":
			return activateCoreAssets(args[1], args[2])
		case "rollback":
			return rollbackCoreAssets(args[1], args[2])
		case "commit":
			return commitCoreAssets(args[1], args[2])
		}
	}
	return errors.New("usage: core-assets prepare ROOT CONFIG SETTINGS STAGE | activate|rollback|commit ROOT STAGE | check-live ROOT")
}

func checkLiveCoreAssets(root string) error {
	config, err := os.ReadFile(filepath.Join(root, "config.yaml"))
	if err != nil {
		return err
	}
	settings, err := os.ReadFile(filepath.Join(root, "settings"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	normalized, err := normalizeCoreMode(config, settings)
	if err != nil {
		return err
	}
	effective, assets, err := collectCoreAssets(normalized)
	if err != nil {
		return err
	}
	if !bytes.Equal(effective, config) {
		return errors.New("managed transport or provider paths changed")
	}
	active, err := readCoreAssetSet(filepath.Join(root, coreAssetDir, "active.json"))
	if err != nil {
		return err
	}
	rules := make(map[string]bool)
	for _, path := range active.Rules {
		rules[path] = true
	}
	for _, asset := range assets {
		if !coreAssetAvailable(filepath.Join(root, asset.Path)) ||
			(asset.Geo && active.Geo[asset.Path] != asset.Cache) || (!asset.Geo && !rules[asset.Path]) {
			return errors.New("configuration needs a new managed asset")
		}
	}
	return nil
}

func corePreflightConfig(config, settings []byte) ([]byte, error) {
	normalized, err := normalizeCoreMode(config, settings)
	if err != nil {
		return nil, err
	}
	normalized, _, err = collectCoreAssets(normalized)
	if bytes.Equal(normalized, config) {
		return config, err
	}
	return normalized, err
}

var coreManagedAssetName = regexp.MustCompile(`^[a-f0-9]{64}(\.(yaml|txt|mrs))?$`)

func validCoreGeoName(name string) bool {
	return name == "GeoSite.dat" || name == "GeoIP.dat" || name == "geoip.metadb" || name == "ASN.mmdb"
}

func activateCoreAssets(root, stage string) (result error) {
	set, err := readCoreAssetSet(filepath.Join(stage, "assets.json"))
	if err != nil {
		return err
	}
	configPath := filepath.Join(root, "config.yaml")
	current, target, err := readSourceConfig(configPath)
	if err != nil {
		return err
	}
	original, err := os.ReadFile(filepath.Join(stage, "original.yaml"))
	if err != nil || !bytes.Equal(current, original) {
		return errors.New("active YAML changed while preparing Clash assets")
	}
	settings, err := os.ReadFile(filepath.Join(root, "settings"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	originalSettings, err := os.ReadFile(filepath.Join(stage, "settings"))
	if err != nil || !bytes.Equal(settings, originalSettings) {
		return errors.New("ASClash settings changed while preparing Clash assets")
	}
	config, err := os.ReadFile(filepath.Join(stage, "config.yaml"))
	if err != nil {
		return err
	}
	backup := filepath.Join(stage, "backup")
	if err := os.Mkdir(backup, 0700); err != nil {
		return err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, rollbackCoreAssets(root, stage))
		}
	}()
	for _, path := range set.Rules {
		if filepath.Dir(path) != filepath.Join(coreAssetDir, "rules") || !coreManagedAssetName.MatchString(filepath.Base(path)) {
			return errors.New("invalid managed rule-provider path")
		}
		if set.PendingRules[path] {
			if err := os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0700); err != nil {
				return err
			}
			continue
		}
		if !coreAssetAvailable(filepath.Join(root, path)) {
			if err := coreAssetCopy(filepath.Join(root, path), filepath.Join(stage, path)); err != nil {
				return err
			}
		}
	}
	for name := range set.Geo {
		if !validCoreGeoName(name) {
			return errors.New("invalid managed geo database")
		}
		active := filepath.Join(root, name)
		staged := filepath.Join(stage, name)
		if before, err := os.Stat(active); err == nil {
			after, err := os.Stat(staged)
			if err != nil {
				return err
			}
			if os.SameFile(before, after) {
				continue
			}
			if !coreAssetAvailable(active) {
				return errors.New("unsupported active geo database path")
			}
			if err := coreAssetCopy(filepath.Join(backup, name), active); err != nil {
				return err
			}
		} else if os.IsNotExist(err) {
			if err := writeSourceBytes(filepath.Join(backup, name+".missing"), nil); err != nil {
				return err
			}
		} else {
			return err
		}
		if err := coreAssetCopy(active, staged); err != nil {
			return err
		}
	}
	if bytes.Equal(current, config) {
		return nil
	}
	if target != "" {
		configPath = target
	}
	if err := writeSourceBytes(filepath.Join(backup, "config.yaml"), current); err != nil {
		return err
	}
	return writeSourceBytes(configPath, config)
}

func rollbackCoreAssets(root, stage string) error {
	backup := filepath.Join(stage, "backup")
	entries, err := os.ReadDir(backup)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var result error
	for _, entry := range entries {
		name := entry.Name()
		saved := filepath.Join(backup, name)
		active := filepath.Join(root, name)
		switch {
		case name == "config.yaml":
			current, target, err := readSourceConfig(active)
			expected, stageErr := os.ReadFile(filepath.Join(stage, "config.yaml"))
			if target != "" {
				active = target
			}
			if err == nil && stageErr == nil && bytes.Equal(current, expected) {
				err = coreAssetCopy(active, saved)
			}
			result = errors.Join(result, err, stageErr)
		case validCoreGeoName(name):
			result = errors.Join(result, coreAssetCopy(active, saved))
		case validCoreGeoName(strings.TrimSuffix(name, ".missing")) && strings.HasSuffix(name, ".missing"):
			err := os.Remove(strings.TrimSuffix(active, ".missing"))
			if !os.IsNotExist(err) {
				result = errors.Join(result, err)
			}
		}
	}
	return result
}

func commitCoreAssets(root, stage string) error {
	path := filepath.Join(root, coreAssetDir, "active.json")
	current, err := readCoreAssetSet(path)
	if err != nil {
		return err
	}
	next, err := readCoreAssetSet(filepath.Join(stage, "assets.json"))
	if err != nil {
		return err
	}
	next.OwnedGeo = make(map[string]bool)
	for name := range next.Geo {
		if !validCoreGeoName(name) {
			return errors.New("invalid managed geo database")
		}
		next.OwnedGeo[name] = current.OwnedGeo[name] ||
			coreAssetAvailable(filepath.Join(stage, "backup", name))
		if _, err := os.Stat(filepath.Join(stage, "backup", name+".missing")); err == nil {
			next.OwnedGeo[name] = true
		}
	}
	for name, owned := range current.OwnedGeo {
		cache := current.Geo[name]
		if !owned || !validCoreGeoName(name) || next.Geo[name] != "" ||
			filepath.Dir(cache) != filepath.Join(coreAssetDir, "geo") || !coreManagedAssetName.MatchString(filepath.Base(cache)) {
			continue
		}
		active := filepath.Join(root, name)
		activeInfo, activeErr := os.Stat(active)
		cacheInfo, cacheErr := os.Stat(filepath.Join(root, cache))
		if activeErr == nil && cacheErr == nil && os.SameFile(activeInfo, cacheInfo) {
			if err := os.Remove(active); err != nil {
				return err
			}
		}
	}
	if err := writeListFile(path, func(out *os.File) error {
		return json.NewEncoder(out).Encode(next)
	}); err != nil {
		return err
	}
	// Keep the last working asset set as well as the newly started one.
	keep := make(map[string]bool)
	for _, set := range []coreAssetSet{current, next} {
		for _, path := range set.Rules {
			keep[path] = true
		}
		for _, path := range set.Geo {
			keep[path] = true
		}
	}
	for _, kind := range []string{"rules", "geo"} {
		dir := filepath.Join(coreAssetDir, kind)
		files, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		for _, file := range files {
			path := filepath.Join(dir, file.Name())
			if file.Type().IsRegular() && coreManagedAssetName.MatchString(file.Name()) && !keep[path] {
				if err := os.Remove(filepath.Join(root, path)); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
		}
	}
	return nil
}
