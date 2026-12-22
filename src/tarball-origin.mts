import type Bun from 'bun'

export const PUBLIC_NPM_REGISTRY_HOST = 'registry.npmjs.org'

export const TRUSTED_REGISTRIES_ENV = 'SOCKET_BUN_SCANNER_TRUSTED_REGISTRIES'

export const UNTRUSTED_REGISTRY_LEVEL_ENV =
  'SOCKET_BUN_SCANNER_UNTRUSTED_REGISTRY_LEVEL'

export type TarballOriginPolicy = {
  trustedHosts: ReadonlySet<string>
  level: Bun.Security.Advisory['level']
}

export const DEFAULT_TARBALL_ORIGIN_POLICY: TarballOriginPolicy = {
  trustedHosts: new Set([PUBLIC_NPM_REGISTRY_HOST]),
  level: 'warn',
}

export function parseTarballOriginPolicy(env: {
  trustedRegistries: string | undefined
  level: string | undefined
}): TarballOriginPolicy {
  const trustedHosts = new Set([PUBLIC_NPM_REGISTRY_HOST])
  for (const entry of (env.trustedRegistries ?? '').split(',')) {
    const trimmed = entry.trim()
    if (trimmed) {
      trustedHosts.add(parseTrustedRegistryHost(trimmed))
    }
  }
  const level = env.level?.trim().toLowerCase() || 'warn'
  if (level !== 'warn' && level !== 'fatal') {
    throw new Error(
      `Socket Security Scanner: ${UNTRUSTED_REGISTRY_LEVEL_ENV} must be "warn" or "fatal".`,
    )
  }
  return { trustedHosts, level }
}

export function parseTrustedRegistryHost(entry: string): string {
  const isUrl = /^https?:\/\/[^/]/i.test(entry)
  const isHost = !/[/\\?#@]/.test(entry) && !entry.endsWith(':')
  const url =
    isUrl || isHost ? URL.parse(isUrl ? entry : `https://${entry}`) : null
  if (!url?.host || url.username || url.password || /[\\\s]/.test(entry)) {
    throw new Error(
      `Socket Security Scanner: ${TRUSTED_REGISTRIES_ENV} contains an invalid entry. Use registry hosts or HTTP(S) URLs without credentials.`,
    )
  }
  return url.host
}

export function isSourceSpec(value: string): boolean {
  return (
    /^\s*(?:https?:|ssh:|git(?:\+[a-z][a-z0-9.-]*)?:|git@|github:|gitlab:|bitbucket:|file:|link:)/i.test(value) ||
    /^\s*(?:\.{1,2}|~|[a-z]:)?[\\/]/i.test(value) ||
    /^\s*[a-z0-9-]+\/[a-z0-9._-]+(?:#.*)?\s*$/i.test(value)
  )
}

export function tarballOriginAdvisories(
  packages: readonly Bun.Security.Package[],
  policy: TarballOriginPolicy,
): Bun.Security.Advisory[] {
  const advisories: Bun.Security.Advisory[] = []
  for (const pkg of packages) {
    if (!pkg) {
      continue
    }
    const sourceVersion = isSourceSpec(pkg.version)
    const tarball =
      pkg.tarball || (isSourceSpec(pkg.requestedRange) ? pkg.requestedRange : '')
    const source = sourceVersion
      ? 'a non-registry source'
      : untrustedTarballSource(tarball, policy)
    if (!source) {
      continue
    }
    const label = sourceVersion ? pkg.name : `${pkg.name}@${pkg.version}`
    advisories.push({
      level: policy.level,
      package: `pkg:npm/${label}`,
      url: null,
      description: sourceVersion
        ? `${label} comes from ${source}. Socket has no npm version to check. Review the source before installing.\n`
        : `${label} comes from ${source}. Socket checks the public npm package with this name and version. Review the source before installing. For a trusted HTTP or HTTPS registry, add its host to ${TRUSTED_REGISTRIES_ENV}.\n`,
    })
  }
  return advisories
}

export function untrustedTarballSource(
  tarball: string | undefined,
  policy: TarballOriginPolicy,
): string | undefined {
  if (!tarball) {
    return undefined
  }
  const url = URL.parse(tarball)
  if (!url || (url.protocol !== 'https:' && url.protocol !== 'http:')) {
    return 'a non-registry source'
  }
  return policy.trustedHosts.has(url.host)
    ? undefined
    : `the registry host ${url.host}`
}
