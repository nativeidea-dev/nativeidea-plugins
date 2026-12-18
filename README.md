# NativeIDEA Plugin Marketplace Registry

Official static Community Plugin Marketplace Registry for [NativeIDEA](https://github.com/nativeidea-dev/nativeidea).

NativeIDEA fetches [`index.json`](https://raw.githubusercontent.com/nativeidea-dev/nativeidea-plugins/main/index.json) directly with ETag caching, offline fallback, and automatic support for **Settings › Tools › Download Mirrors**.

## Repository Layout

- `publishers/<namespace>.yaml` — Publisher namespace registration binding `<namespace>.*` plugin IDs to Ed25519 public keys.
- `plugins/<publisher>.<name>.yaml` — Plugin catalog metadata and per-target `.niplugin` release artifacts (`macos_arm64`, `macos_x64`, `windows_x64`, `windows_arm64`, `linux_x64`, `linux_arm64`, or `universal`).
- `revoked.yaml` — Kill-switch revocation list by plugin ID or artifact SHA-256 digest.
- `cmd/gen-index/` — Pure-Go strict validator and deterministic `index.json` generator.
- `index.json` — Pre-generated static marketplace index consumed by NativeIDEA.

## Submitting a Plugin

1. **Generate an Ed25519 signing key pair** using [`nativeidea-plugin-sdk`](https://github.com/nativeidea-dev/nativeidea-plugin-sdk):
   ```sh
   go run github.com/nativeidea-dev/nativeidea-plugin-sdk/cmd/nativeidea-plugin@v0.1.0 keygen -out publisher.key
   ```
   Keep `publisher.key` private (e.g., in GitHub Actions Secrets). Never commit private keys.

2. **Register your publisher namespace** by adding `publishers/<your-namespace>.yaml`:
   ```yaml
   name: "Your Publisher Name"
   website: "https://example.com"
   public_keys:
     - "<base64-ed25519-public-key>"
   ```

3. **Build, sign, and publish** target `.niplugin` packages to your repository's GitHub Releases.

4. **Add or update** `plugins/<your-namespace>.<plugin-name>.yaml` with your plugin metadata, HTTPS download URLs, and 64-character SHA-256 checksums.

5. **Regenerate and validate `index.json`** before opening a Pull Request:
   ```sh
   go run ./cmd/gen-index -root . -out index.json
   go test -count=1 ./...
   ```

## Trust Tiers

- **Official** (`official: true`): Signed by NativeIDEA's official Ed25519 release keys.
- **Verified Community**: Signed by a publisher Ed25519 key registered under `publishers/<namespace>.yaml` matching the plugin's `<namespace>.*` ID.
- **Unverified Local**: Unsigned or self-signed local plugins (only permitted when developer mode is explicitly enabled in NativeIDEA).

## Related Repositories

- [nativeidea-dev/nativeidea](https://github.com/nativeidea-dev/nativeidea) — NativeIDEA desktop IDE host
- [nativeidea-dev/nativeidea-plugin-sdk](https://github.com/nativeidea-dev/nativeidea-plugin-sdk) — Official Go Plugin SDK and C-ABI contract
- [nativeidea-dev/nativeidea-official-plugins](https://github.com/nativeidea-dev/nativeidea-official-plugins) — Official first-party plugins

## License

Apache License 2.0 — see [LICENSE](LICENSE).
