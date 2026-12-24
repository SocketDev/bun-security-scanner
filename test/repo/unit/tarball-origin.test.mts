import { describe, expect, test } from 'bun:test'
import type Bun from 'bun'
import { createSecurityScanner } from '../../../src/scanner-bootstrap.mts'
import {
  DEFAULT_TARBALL_ORIGIN_POLICY,
  parseTarballOriginPolicy,
  tarballOriginAdvisories,
  TRUSTED_REGISTRIES_ENV,
} from '../../../src/tarball-origin.mts'
import type { TarballOriginPolicy } from '../../../src/tarball-origin.mts'

function lodashFrom(tarball: string): Bun.Security.Package {
  return {
    name: 'lodash',
    version: '4.17.21',
    requestedRange: '^4.17.0',
    tarball,
  }
}

const PUBLIC_TARBALL = 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz'
const PRIVATE_TARBALL =
  'https://npm.internal-example.test/lodash/-/lodash-4.17.21.tgz'
const UNTRUSTED_TARBALL =
  'https://mirror.untrusted-example.test/lodash/-/lodash-4.17.21.tgz'

const LOCAL_PATHS = [
  './secret',
  '../vendor/secret.tgz',
  '/vendor/secret',
  '~/secret',
  'C:\\vendor\\secret',
  '\\\\server\\secret',
]

describe('tarballOriginAdvisories', () => {
  test('a public npm registry tarball raises no advisory', () => {
    expect(
      tarballOriginAdvisories(
        [lodashFrom(PUBLIC_TARBALL)],
        DEFAULT_TARBALL_ORIGIN_POLICY,
      ),
    ).toEqual([])
  })

  test('a configured private registry raises no advisory', () => {
    const policy = parseTarballOriginPolicy({
      trustedRegistries: 'https://npm.internal-example.test/',
      level: undefined,
    })
    expect(
      tarballOriginAdvisories([lodashFrom(PRIVATE_TARBALL)], policy),
    ).toEqual([])
  })

  test('an unconfigured custom registry raises a warn advisory', () => {
    const advisories = tarballOriginAdvisories(
      [lodashFrom(UNTRUSTED_TARBALL)],
      DEFAULT_TARBALL_ORIGIN_POLICY,
    )
    expect(advisories).toHaveLength(1)
    expect(advisories[0]).toMatchObject({
      level: 'warn',
      package: 'pkg:npm/lodash@4.17.21',
      url: null,
    })
    expect(advisories[0]!.description).toContain(
      'mirror.untrusted-example.test',
    )
  })

  test('a configured level of fatal blocks an unconfigured registry', () => {
    const policy = parseTarballOriginPolicy({
      trustedRegistries: undefined,
      level: 'fatal',
    })
    expect(
      tarballOriginAdvisories([lodashFrom(UNTRUSTED_TARBALL)], policy)[0]
        ?.level,
    ).toBe('fatal')
  })

  test('a git or file source raises an advisory', () => {
    const advisories = tarballOriginAdvisories(
      [
        lodashFrom('git+ssh://git@example-forge.test/fixture/lodash.git'),
        lodashFrom('file:../vendor/lodash-4.17.21.tgz'),
      ],
      DEFAULT_TARBALL_ORIGIN_POLICY,
    )
    expect(advisories.map(advisory => advisory.level)).toEqual([
      'warn',
      'warn',
    ])
  })

  test('the advisory omits credentials from the tarball URL', () => {
    const [advisory] = tarballOriginAdvisories(
      [
        lodashFrom(
          'https://fixture-user:fixture-secret@mirror.untrusted-example.test/lodash.tgz',
        ),
      ],
      DEFAULT_TARBALL_ORIGIN_POLICY,
    )
    expect(advisory?.description).not.toContain('fixture-secret')
  })

  test('trusts the configured host and port only', () => {
    const policy = parseTarballOriginPolicy({
      trustedRegistries: 'https://npm.internal-example.test:8443/npm/',
      level: 'fatal',
    })
    const advisories = tarballOriginAdvisories(
      [
        lodashFrom('https://npm.internal-example.test:8443/other/pkg.tgz'),
        lodashFrom(PRIVATE_TARBALL),
      ],
      policy,
    )
    expect(advisories).toHaveLength(1)
    expect(advisories[0]?.level).toBe('fatal')
    expect(advisories[0]?.description).toContain('npm.internal-example.test.')
  })

  test.each([
    'git+https://example.test/owner/repo.git',
    'git+ssh://git@example.test/owner/repo.git',
    'git://example.test/owner/repo.git',
    'github:owner/repo',
    'owner/repo#main',
    'ssh://git@example.test/owner/repo',
    'file:../fixture',
    'link:../fixture',
    ...LOCAL_PATHS,
  ])('flags an explicit source without a tarball: %s', requestedRange => {
    const advisories = tarballOriginAdvisories(
      [{ ...lodashFrom(''), requestedRange }],
      DEFAULT_TARBALL_ORIGIN_POLICY,
    )
    expect(advisories).toHaveLength(1)
    expect(advisories[0]?.level).toBe('warn')
    expect(advisories[0]?.description).not.toContain(requestedRange)
  })

  test('uses the trust list for tarball URLs in the requested range', () => {
    const advisories = tarballOriginAdvisories(
      [PUBLIC_TARBALL, UNTRUSTED_TARBALL].map(requestedRange => ({
        ...lodashFrom(''),
        requestedRange,
      })),
      DEFAULT_TARBALL_ORIGIN_POLICY,
    )
    expect(advisories).toHaveLength(1)
    expect(advisories[0]?.description).toContain('mirror.untrusted-example.test')
  })

  test.each(['^4.17.0', 'latest', 'npm:@scope/pkg@1', 'workspace:*', ''])(
    'does not infer a source from %s without a tarball',
    requestedRange => {
      expect(
        tarballOriginAdvisories(
          [{ ...lodashFrom(''), requestedRange }],
          DEFAULT_TARBALL_ORIGIN_POLICY,
        ),
      ).toEqual([])
    },
  )
})

describe('parseTarballOriginPolicy', () => {
  test('accepts bare hosts and URLs and keeps the public registry', () => {
    const policy: TarballOriginPolicy = parseTarballOriginPolicy({
      trustedRegistries:
        ' NPM.Internal-Example.test , https://registry.example-two.test:8443/npm/ ,',
      level: ' WARN ',
    })
    expect([...policy.trustedHosts].sort()).toEqual([
      'npm.internal-example.test',
      'registry.example-two.test:8443',
      'registry.npmjs.org',
    ])
    expect(policy.level).toBe('warn')
  })

  test('an invalid registry entry keeps its credentials out of the error', () => {
    let message = ''
    try {
      parseTarballOriginPolicy({
        trustedRegistries: 'https://fixture-user:fixture-secret@[not-a-host',
        level: undefined,
      })
    } catch (e) {
      message = (e as Error).message
    }
    expect(message).toContain(TRUSTED_REGISTRIES_ENV)
    expect(message).not.toContain('fixture-secret')
  })

  test.each([
    'file:///tmp/fixture',
    'git+ssh://registry.example.test/',
    'https://user:secret@registry.example.test/',
    'registry.example.test/path',
    'https:///missing-host',
  ])('rejects invalid registry entry %s', entry => {
    expect(() =>
      parseTarballOriginPolicy({ trustedRegistries: entry, level: 'warn' }),
    ).toThrow(TRUSTED_REGISTRIES_ENV)
  })

  test('keeps invalid level values out of errors', () => {
    expect(() =>
      parseTarballOriginPolicy({ trustedRegistries: undefined, level: 'secret' }),
    ).toThrow(
      /^Socket Security Scanner: SOCKET_BUN_SCANNER_UNTRUSTED_REGISTRY_LEVEL must be "warn" or "fatal"\.$/,
    )
  })

  test('rejects an unknown level', () => {
    expect(() =>
      parseTarballOriginPolicy({
        trustedRegistries: undefined,
        level: 'block',
      }),
    ).toThrow(Error)
  })
})

describe('createSecurityScanner tarball origin', () => {
  test('blocks source versions without printing or sending them to npm lookup', async () => {
    const sent: string[] = []
    const scanner = createSecurityScanner(
      async function* (packages) {
        sent.push(...packages.splice(0).map(pkg => pkg.version))
        yield []
      },
      { ...DEFAULT_TARBALL_ORIGIN_POLICY, level: 'fatal' },
    )
    const sources = [
      'git+https://user:secret@example.test/fixture.git',
      'http://user:secret@example.test/fixture.tgz',
      'https://example.test/fixture.tgz?token=secret',
      'ssh://git@example.test/secret',
      'owner/secret#main',
      'file:../secret',
      'link:../secret',
      ...LOCAL_PATHS,
    ]
    const advisories = await scanner.scan({
      packages: [
        ...sources.map(version => ({ ...lodashFrom(''), version })),
        lodashFrom(PUBLIC_TARBALL),
      ],
    })
    expect(sent).toEqual(['4.17.21'])
    expect(advisories).toHaveLength(sources.length)
    expect(advisories.every(item => item.level === 'fatal')).toBe(true)
    expect(JSON.stringify(advisories)).not.toContain('secret')
  })

  test('reports the origin advisory beside Socket results', async () => {
    const scanner = createSecurityScanner(async function* (packages) {
      packages.splice(0)
      yield []
    })
    const advisories = await scanner.scan({
      packages: [lodashFrom(PUBLIC_TARBALL), lodashFrom(UNTRUSTED_TARBALL)],
    })
    expect(advisories).toHaveLength(1)
    expect(advisories[0]!.level).toBe('warn')
  })
})
