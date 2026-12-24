# Bun Security Scanner

Socket's Bun security scanner integrates with Bun's package installer security
provider API. It checks packages during `bun install` and can apply Socket
organization policy when authenticated.

## Setup

Install the package as a development dependency:

```sh
bun add -d @socketsecurity/bun-security-scanner
```

Enable it in `bunfig.toml`:

```toml
[install.security]
scanner = "@socketsecurity/bun-security-scanner"
```

Bun loads the provider on package installation. See the [Bun security scanner
API](https://bun.com/docs/install/security-scanner-api) for Bun's provider
configuration and lifecycle.

## Authentication modes

Without a Socket token, the scanner uses Socket's public API in free mode. To
apply organization policy, save an API token with the Socket CLI:

```sh
pnpm add --global socket
socket login
bun install
```

The scanner reads the saved token from the user-level Socket CLI settings.
Provide a token with the `packages` scope. Keep user-level credentials out of
project files and logs.

## Scan behavior

The scanner checks where each package comes from. It sends names and
versions to Socket in groups. Socket checks for risks and applies your
team’s rules when you sign in. A scan can miss risks.

## Package sources

The same name and version can hide different code. By default, the scanner
warns you if a package comes from a source other than `registry.npmjs.org`.

If Bun gives no tarball URL, the scanner checks what you asked to install.
A tag or version alone won’t cause a source warning. If the version is a
Git link, URL, or file path, the scanner warns you and skips the npm lookup.

List hosts you trust by name or HTTP(S) URL. Leave out login details.
This trusts all paths on each host and port you list.

```sh
export SOCKET_BUN_SCANNER_TRUSTED_REGISTRIES="npm.example.com,https://registry.example.com/npm/"
```

To block installs from sources you don’t trust, set
`SOCKET_BUN_SCANNER_UNTRUSTED_REGISTRY_LEVEL=fatal`.

## Troubleshooting

- Confirm the package is installed and the `[install.security]` scanner entry
  is present in `bunfig.toml`.
- Check that the Bun version supports the security-provider API.
- For organization policy, confirm `socket login` completed with a token that
  has the `packages` scope.
- Review Bun's installer output and the Socket service response for scan
  failures.

For installation and provider details, see the [Bun security scanner
API](https://bun.com/docs/install/security-scanner-api). For Socket account
support, visit [Socket Documentation](https://docs.socket.dev).
