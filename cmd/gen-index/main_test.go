package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildIndexRepoCatalog(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	idx, err := BuildIndex(root)
	if err != nil {
		t.Fatalf("BuildIndex(repo): %v", err)
	}
	if idx.SchemaVersion != 1 {
		t.Fatalf("SchemaVersion = %d, want 1", idx.SchemaVersion)
	}
	pub, ok := idx.Publishers["nativeidea"]
	if !ok || !pub.Official || len(pub.PublicKeys) == 0 {
		t.Fatalf("unexpected official publisher: %+v", pub)
	}
	if len(idx.Plugins) < 2 {
		t.Fatalf("expected at least 2 official plugins, got %+v", idx.Plugins)
	}
	byID := make(map[string]RegistryPlugin, len(idx.Plugins))
	for _, p := range idx.Plugins {
		byID[p.ID] = p
		if p.IconURL == "" || len(p.Versions) == 0 {
			t.Fatalf("expected %s to declare icon_url and at least one version: %+v", p.ID, p)
		}
	}
	for _, wantID := range []string{"nativeidea.vim", "nativeidea.mybatisx"} {
		if _, ok := byID[wantID]; !ok {
			t.Fatalf("expected plugin %q in catalog, got %+v", wantID, idx.Plugins)
		}
	}
}

func TestBuildIndexWithArtifactsAndValidationErrors(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	tmp := t.TempDir()
	for _, sub := range []string{"publishers", "plugins"} {
		if err := os.MkdirAll(filepath.Join(tmp, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "publishers", "acme.yaml"), []byte(
		"name: Acme\nwebsite: https://example.com\npublic_keys:\n  - "+pubB64+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "plugins", "acme.hello.yaml"), []byte(`id: acme.hello
name: Hello
publisher: acme
description: Sample plugin
category: tools
icon_url: https://raw.githubusercontent.com/acme/hello/main/assets/icon.png
repository: https://github.com/acme/hello
versions:
  - version: "1.0.0"
    min_ide_version: "0.1.0"
    artifacts:
      macos_arm64:
        url: https://github.com/acme/hello/releases/download/v1.0.0/acme.hello-1.0.0-macos_arm64.niplugin
        sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        size: 12345
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "revoked.yaml"), []byte("plugin_ids: []\nsha256s: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(tmp, "index.json")
	var buf bytes.Buffer
	if err := run(tmp, outPath, false, &buf); err != nil {
		t.Fatalf("generate index.json: %v", err)
	}
	if err := run(tmp, outPath, true, &buf); err != nil {
		t.Fatalf("check index.json: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed RegistryIndex
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal generated index.json: %v", err)
	}
	if len(parsed.Plugins) != 1 || parsed.Plugins[0].Versions[0].Artifacts["macos_arm64"].Size != 12345 {
		t.Fatalf("unexpected parsed index: %+v", parsed)
	}
	if parsed.Plugins[0].IconURL != "https://raw.githubusercontent.com/acme/hello/main/assets/icon.png" {
		t.Fatalf("unexpected icon_url: %q", parsed.Plugins[0].IconURL)
	}

	// Reject empty versions list (unpublished plugin).
	if err := os.WriteFile(filepath.Join(tmp, "plugins", "acme.hello.yaml"), []byte(`id: acme.hello
name: Hello
publisher: acme
description: Sample plugin
category: tools
versions: []
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildIndex(tmp); err == nil || !strings.Contains(err.Error(), "at least one released version") {
		t.Fatalf("expected empty versions validation error, got %v", err)
	}

	// Reject non-HTTPS icon_url.
	if err := os.WriteFile(filepath.Join(tmp, "plugins", "acme.hello.yaml"), []byte(`id: acme.hello
name: Hello
publisher: acme
description: Sample plugin
category: tools
icon_url: http://insecure.example.com/icon.png
versions:
  - version: "1.0.0"
    artifacts:
      universal:
        url: https://example.com/plugin.niplugin
        sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildIndex(tmp); err == nil || !strings.Contains(err.Error(), "icon_url") {
		t.Fatalf("expected icon_url https validation error, got %v", err)
	}

	// Reject non-HTTPS artifact URL.
	if err := os.WriteFile(filepath.Join(tmp, "plugins", "acme.hello.yaml"), []byte(`id: acme.hello
name: Hello
publisher: acme
description: Sample plugin
category: tools
versions:
  - version: "1.0.0"
    artifacts:
      universal:
        url: http://insecure.example.com/plugin.niplugin
        sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildIndex(tmp); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected https validation error, got %v", err)
	}

	// Reject publisher namespace mismatch.
	if err := os.WriteFile(filepath.Join(tmp, "plugins", "acme.hello.yaml"), []byte(`id: acme.hello
name: Hello
publisher: other
description: Sample plugin
category: tools
versions: []
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildIndex(tmp); err == nil || !strings.Contains(err.Error(), "must match id prefix") {
		t.Fatalf("expected publisher mismatch error, got %v", err)
	}
}
