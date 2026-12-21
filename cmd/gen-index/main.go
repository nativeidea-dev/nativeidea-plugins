// Command gen-index validates publishers/, plugins/, and revoked.yaml and
// generates the deterministic static marketplace index.json consumed by NativeIDEA.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/nativeidea-dev/nativeidea-plugin-sdk/pkg/pluginapi"
	"go.yaml.in/yaml/v3"
	"golang.org/x/mod/semver"
)

const schemaVersion = 1

var (
	publisherPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,38}$`)
	pluginIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,38}\.[a-z0-9][a-z0-9._-]{0,62}$`)
	validCategories  = map[string]bool{
		"languages":   true,
		"themes":      true,
		"icon-themes": true,
		"linters":     true,
		"vcs":         true,
		"ai":          true,
		"frameworks":  true,
		"tools":       true,
		"other":       true,
	}
	validTargets = map[string]bool{
		"macos_arm64":   true,
		"macos_x64":     true,
		"windows_x64":   true,
		"windows_arm64": true,
		"linux_x64":     true,
		"linux_arm64":   true,
		"universal":     true,
	}
)

// RegistryIndex matches NativeIDEA internal/plugins.RegistryIndex.
type RegistryIndex struct {
	SchemaVersion int                          `json:"schema_version"`
	UpdatedAt     string                       `json:"updated_at,omitempty"`
	Publishers    map[string]RegistryPublisher `json:"publishers"`
	Plugins       []RegistryPlugin             `json:"plugins"`
	Revoked       RegistryRevocations          `json:"revoked,omitempty"`
}

// RegistryPublisher binds a publisher namespace (<publisher>.*) to Ed25519 keys.
type RegistryPublisher struct {
	Name       string   `yaml:"name" json:"name"`
	Website    string   `yaml:"website,omitempty" json:"website,omitempty"`
	Official   bool     `yaml:"official,omitempty" json:"official,omitempty"`
	PublicKeys []string `yaml:"public_keys" json:"public_keys"`
}

// RegistryPlugin describes a catalog entry in index.json.
type RegistryPlugin struct {
	ID                 string                  `yaml:"id" json:"id"`
	Name               string                  `yaml:"name" json:"name"`
	Publisher          string                  `yaml:"publisher" json:"publisher"`
	PublisherName      string                  `yaml:"publisher_name,omitempty" json:"publisher_name,omitempty"`
	Description        string                  `yaml:"description" json:"description"`
	DescriptionLocales map[string]string       `yaml:"description_locales,omitempty" json:"description_locales,omitempty"`
	Category           string                  `yaml:"category" json:"category"`
	IconURL            string                  `yaml:"icon_url,omitempty" json:"icon_url,omitempty"`
	Homepage           string                  `yaml:"homepage,omitempty" json:"homepage,omitempty"`
	Repository         string                  `yaml:"repository,omitempty" json:"repository,omitempty"`
	Downloads          int                     `yaml:"downloads,omitempty" json:"downloads,omitempty"`
	Featured           bool                    `yaml:"featured,omitempty" json:"featured,omitempty"`
	Example            bool                    `yaml:"example,omitempty" json:"example,omitempty"`
	Suggest            []string                `yaml:"suggest,omitempty" json:"suggest,omitempty"`
	Permissions        []string                `yaml:"permissions,omitempty" json:"permissions,omitempty"`
	Contributions      []string                `yaml:"contributions,omitempty" json:"contributions,omitempty"`
	Versions           []RegistryPluginVersion `yaml:"versions" json:"versions"`
}

// RegistryPluginVersion describes one release with per-target artifacts.
type RegistryPluginVersion struct {
	Version       string                      `yaml:"version" json:"version"`
	MinIDEVersion string                      `yaml:"min_ide_version,omitempty" json:"min_ide_version,omitempty"`
	ReleaseNotes  string                      `yaml:"release_notes,omitempty" json:"release_notes,omitempty"`
	Artifacts     map[string]RegistryArtifact `yaml:"artifacts" json:"artifacts"`
}

// RegistryArtifact points to a downloadable .niplugin package for one target.
type RegistryArtifact struct {
	URL       string `yaml:"url" json:"url"`
	SHA256    string `yaml:"sha256" json:"sha256"`
	Signature string `yaml:"signature,omitempty" json:"signature,omitempty"`
	Size      int64  `yaml:"size,omitempty" json:"size,omitempty"`
}

// RegistryRevocations is the kill-switch list published in index.json.
type RegistryRevocations struct {
	PluginIDs []string `yaml:"plugin_ids,omitempty" json:"plugin_ids,omitempty"`
	SHA256s   []string `yaml:"sha256s,omitempty" json:"sha256s,omitempty"`
}

func main() {
	root := flag.String("root", ".", "registry repository root containing publishers/, plugins/, and revoked.yaml")
	out := flag.String("out", "index.json", "output index.json path")
	check := flag.Bool("check", false, "validate registry and fail if index.json differs from generated output")
	flag.Parse()

	if err := run(*root, *out, *check, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "gen-index: %v\n", err)
		os.Exit(1)
	}
}

func run(root, outPath string, checkOnly bool, stdout io.Writer) error {
	idx, err := BuildIndex(root)
	if err != nil {
		return err
	}
	encoded, err := MarshalIndex(idx)
	if err != nil {
		return err
	}
	if checkOnly {
		existing, err := os.ReadFile(outPath)
		if err != nil {
			return fmt.Errorf("read existing %s: %w", outPath, err)
		}
		if !bytes.Equal(existing, encoded) {
			return fmt.Errorf("%s is out of date; run `go run ./cmd/gen-index -root . -out %s`", outPath, outPath)
		}
		fmt.Fprintf(stdout, "registry OK (%d publishers, %d plugins)\n", len(idx.Publishers), len(idx.Plugins))
		return nil
	}
	if err := os.WriteFile(outPath, encoded, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s (%d publishers, %d plugins)\n", outPath, len(idx.Publishers), len(idx.Plugins))
	return nil
}

// BuildIndex loads and validates all registry YAML files under root.
func BuildIndex(root string) (*RegistryIndex, error) {
	publishers, err := loadPublishers(filepath.Join(root, "publishers"))
	if err != nil {
		return nil, err
	}
	plugins, err := loadPlugins(filepath.Join(root, "plugins"), publishers)
	if err != nil {
		return nil, err
	}
	revoked, err := loadRevoked(filepath.Join(root, "revoked.yaml"))
	if err != nil {
		return nil, err
	}
	return &RegistryIndex{
		SchemaVersion: schemaVersion,
		Publishers:    publishers,
		Plugins:       plugins,
		Revoked:       revoked,
	}, nil
}

// MarshalIndex serializes idx with deterministic 2-space JSON indentation.
func MarshalIndex(idx *RegistryIndex) ([]byte, error) {
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func decodeStrictYAML(data []byte, dst any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing YAML document")
	}
	return nil
}

func loadPublishers(dir string) (map[string]RegistryPublisher, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read publishers dir: %w", err)
	}
	out := make(map[string]RegistryPublisher)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		ns := strings.TrimSuffix(entry.Name(), ".yaml")
		if !publisherPattern.MatchString(ns) {
			return nil, fmt.Errorf("publishers/%s: invalid publisher namespace %q", entry.Name(), ns)
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		var pub RegistryPublisher
		if err := decodeStrictYAML(data, &pub); err != nil {
			return nil, fmt.Errorf("publishers/%s: %w", entry.Name(), err)
		}
		pub.Name = strings.TrimSpace(pub.Name)
		pub.Website = strings.TrimSpace(pub.Website)
		if pub.Name == "" {
			return nil, fmt.Errorf("publishers/%s: name is required", entry.Name())
		}
		if pub.Website != "" {
			if err := validateHTTPSURL(pub.Website); err != nil {
				return nil, fmt.Errorf("publishers/%s: website: %w", entry.Name(), err)
			}
		}
		if len(pub.PublicKeys) == 0 {
			return nil, fmt.Errorf("publishers/%s: at least one Ed25519 public_key is required", entry.Name())
		}
		for i, k := range pub.PublicKeys {
			if _, err := pluginapi.DecodePublicKey(k); err != nil {
				return nil, fmt.Errorf("publishers/%s: public_keys[%d]: %w", entry.Name(), i, err)
			}
		}
		out[ns] = pub
	}
	return out, nil
}

func loadPlugins(dir string, publishers map[string]RegistryPublisher) ([]RegistryPlugin, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read plugins dir: %w", err)
	}
	plugins := make([]RegistryPlugin, 0, len(entries))
	seenIDs := make(map[string]bool)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		fileID := strings.TrimSuffix(entry.Name(), ".yaml")
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		var p RegistryPlugin
		if err := decodeStrictYAML(data, &p); err != nil {
			return nil, fmt.Errorf("plugins/%s: %w", entry.Name(), err)
		}
		p.ID = strings.ToLower(strings.TrimSpace(p.ID))
		p.Publisher = strings.ToLower(strings.TrimSpace(p.Publisher))
		p.Name = strings.TrimSpace(p.Name)
		p.Description = strings.TrimSpace(p.Description)
		p.Category = strings.ToLower(strings.TrimSpace(p.Category))
		p.IconURL = strings.TrimSpace(p.IconURL)

		if p.ID != fileID {
			return nil, fmt.Errorf("plugins/%s: id %q must match filename %q", entry.Name(), p.ID, fileID)
		}
		if !pluginIDPattern.MatchString(p.ID) {
			return nil, fmt.Errorf("plugins/%s: invalid plugin id %q", entry.Name(), p.ID)
		}
		if seenIDs[p.ID] {
			return nil, fmt.Errorf("plugins/%s: duplicate plugin id %q", entry.Name(), p.ID)
		}
		seenIDs[p.ID] = true

		prefix, _, _ := strings.Cut(p.ID, ".")
		if p.Publisher != prefix {
			return nil, fmt.Errorf("plugins/%s: publisher %q must match id prefix %q", entry.Name(), p.Publisher, prefix)
		}
		pub, ok := publishers[p.Publisher]
		if !ok {
			return nil, fmt.Errorf("plugins/%s: unregistered publisher %q", entry.Name(), p.Publisher)
		}
		if p.PublisherName == "" {
			p.PublisherName = pub.Name
		}
		if p.Name == "" {
			return nil, fmt.Errorf("plugins/%s: name is required", entry.Name())
		}
		if p.Description == "" {
			return nil, fmt.Errorf("plugins/%s: description is required", entry.Name())
		}
		if !validCategories[p.Category] {
			return nil, fmt.Errorf("plugins/%s: unsupported category %q", entry.Name(), p.Category)
		}
		if p.IconURL != "" {
			if err := validateHTTPSURL(p.IconURL); err != nil {
				return nil, fmt.Errorf("plugins/%s: icon_url: %w", entry.Name(), err)
			}
		}
		if p.Homepage != "" {
			if err := validateHTTPSURL(p.Homepage); err != nil {
				return nil, fmt.Errorf("plugins/%s: homepage: %w", entry.Name(), err)
			}
		}
		if p.Repository != "" {
			if err := validateHTTPSURL(p.Repository); err != nil {
				return nil, fmt.Errorf("plugins/%s: repository: %w", entry.Name(), err)
			}
		}
		if len(p.Versions) == 0 {
			return nil, fmt.Errorf("plugins/%s: at least one released version is required", entry.Name())
		}
		seenVersions := make(map[string]bool)
		for i, v := range p.Versions {
			norm := normalizeSemver(v.Version)
			if !semver.IsValid(norm) {
				return nil, fmt.Errorf("plugins/%s: versions[%d]: invalid semver %q", entry.Name(), i, v.Version)
			}
			if seenVersions[v.Version] {
				return nil, fmt.Errorf("plugins/%s: duplicate version %q", entry.Name(), v.Version)
			}
			seenVersions[v.Version] = true
			if v.MinIDEVersion != "" && !semver.IsValid(normalizeSemver(v.MinIDEVersion)) {
				return nil, fmt.Errorf("plugins/%s: versions[%d]: invalid min_ide_version %q", entry.Name(), i, v.MinIDEVersion)
			}
			if len(v.Artifacts) == 0 {
				return nil, fmt.Errorf("plugins/%s: versions[%d] (%s): at least one target artifact is required", entry.Name(), i, v.Version)
			}
			for target, art := range v.Artifacts {
				if !validTargets[target] {
					return nil, fmt.Errorf("plugins/%s: versions[%d]: unknown target %q", entry.Name(), i, target)
				}
				if err := validateHTTPSURL(art.URL); err != nil {
					return nil, fmt.Errorf("plugins/%s: versions[%d].artifacts[%s].url: %w", entry.Name(), i, target, err)
				}
				if err := validateSHA256(art.SHA256); err != nil {
					return nil, fmt.Errorf("plugins/%s: versions[%d].artifacts[%s].sha256: %w", entry.Name(), i, target, err)
				}
			}
		}
		plugins = append(plugins, p)
	}
	slices.SortFunc(plugins, func(a, b RegistryPlugin) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return plugins, nil
}

func loadRevoked(path string) (RegistryRevocations, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RegistryRevocations{}, nil
		}
		return RegistryRevocations{}, err
	}
	var rev RegistryRevocations
	if err := decodeStrictYAML(data, &rev); err != nil {
		return RegistryRevocations{}, fmt.Errorf("revoked.yaml: %w", err)
	}
	for i, id := range rev.PluginIDs {
		if !pluginIDPattern.MatchString(strings.ToLower(strings.TrimSpace(id))) {
			return RegistryRevocations{}, fmt.Errorf("revoked.yaml: plugin_ids[%d]: invalid plugin id %q", i, id)
		}
	}
	for i, digest := range rev.SHA256s {
		if err := validateSHA256(digest); err != nil {
			return RegistryRevocations{}, fmt.Errorf("revoked.yaml: sha256s[%d]: %w", i, err)
		}
	}
	slices.Sort(rev.PluginIDs)
	slices.Sort(rev.SHA256s)
	return rev, nil
}

func validateHTTPSURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("must be an https:// URL, got %q", raw)
	}
	return nil
}

func validateSHA256(raw string) error {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "sha256:")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return fmt.Errorf("must be 64 hex characters, got %q", raw)
	}
	return nil
}

func normalizeSemver(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if !strings.HasPrefix(v, "v") {
		return "v" + v
	}
	return v
}
