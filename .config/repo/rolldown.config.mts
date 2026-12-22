/**
 * @file Rolldown configuration for the Bun security scanner bundle. One ESM
 *   entry (the scanner module has a top-level await in its token bootstrap, so
 *   CJS output is off the table); every runtime dep — socket-lib, the Socket
 *   SDK, and packageurl-js — is vendored into the bundle so the published
 *   plugin carries zero runtime dependencies, the same dist shape
 *   socket-packageurl-js and socket-sdk-js publish. Only the `bun` module and
 *   node builtins stay external.
 */

import Module from 'node:module'
import path from 'node:path'
import process from 'node:process'

import { createLibStubPlugin } from './rolldown/lib-stub.mts'
import { createRetiredSdkTokenPlugin } from './rolldown/retired-sdk-token.mts'
import { REPO_ROOT } from '../../scripts/repo/runtime.mts'

import type { OutputOptions, Plugin, RolldownOptions } from 'rolldown'

const rootPath = REPO_ROOT
const srcPath = path.join(rootPath, 'src')
const distPath = path.join(rootPath, 'dist')

// `json/parse` eagerly requires `schema/validate`, which eagerly requires
// @sinclair/typebox/value (~335KB rendered) — but `validateSchema` only runs
// when a caller passes a schema to `parseJsonSafe`, and nothing on this
// scanner's import surface (logger/default, secrets/socket-api-token,
// env/xdg, plus the self-contained sdk + packageurl-js bundles) ever does.
// Likewise `secrets/find.js` eagerly requires `secrets/keychain.js`, which
// pulls the macos/linux/windows backends (~267KB rendered with their
// vendored dpapi/keytar glue) — but this scanner's ONLY token read is
// `readSocketApiTokenSync({ allowEnvOnly: true })`, and find.js
// short-circuits (`if (allowEnvOnly) return`) before any keychain call — a
// keychain prompt inside `bun install` is unacceptable, so no future call
// site may drop allowEnvOnly either. Stubbing keychain drops the three OS
// backends from the graph automatically. `secrets/broker.js` (2.8KB) is
// deliberately NOT stubbed: stubbing it perturbs rolldown's module dedup so
// two copies of env/rewire collide on one renamed binding inside the sdk's
// pre-bundled region (`require_rewire$1` redeclared; getEnvValue lands
// undefined) — bisected empirically, dist.test.ts catches it.
// Verified reachable-from-THIS-repo only through those eager require chains;
// the built bundle is smoke-tested in every mode by test/dist.test.ts.
const LIB_STUB_PATTERN =
  /@socketsecurity\/lib\/dist\/(?:schema\/validate|secrets\/keychain)\.js$/

/**
 * Rewrite bare Node builtin imports to the `node:` protocol + externalize
 * them, so a vendored dependency's `require('fs')` doesn't leak into the
 * bundle. Same shape as socket-sdk-js's resolveId hook; `bun` rides along
 * because the scanner entry imports the Bun runtime module, which only exists
 * inside Bun itself.
 */
export function createNodeProtocolPlugin(): Plugin {
  const builtins = new Set(
    Module.builtinModules.filter(m => !m.startsWith('node:')),
  )
  return {
    name: 'node-protocol',
    resolveId(source) {
      if (builtins.has(source)) {
        return { __proto__: null, id: `node:${source}`, external: true }
      }
      if (source === 'bun' || source.startsWith('bun:')) {
        return { __proto__: null, id: source, external: true }
      }
      return undefined
    },
  }
}

export const buildConfig: RolldownOptions & { output: OutputOptions } = {
  experimental: { attachDebugInfo: 'none' },
  input: {
    index: path.join(srcPath, 'index.mts'),
  },
  output: {
    banner: '/* Socket Security Scanner for Bun - Built with rolldown */',
    codeSplitting: false,
    comments: { legal: true, annotation: true, jsdoc: false },
    dir: distPath,
    entryFileNames: '[name].js',
    format: 'esm',
    minify: false,
    sourcemap: false,
  },
  platform: 'node',
  plugins: [
    createLibStubPlugin({ stubPattern: LIB_STUB_PATTERN }),
    createRetiredSdkTokenPlugin(path.join(srcPath, 'retired-api-token.mts')),
    createNodeProtocolPlugin(),
  ],
  transform: {
    define: {
      'process.env.NODE_ENV': JSON.stringify(
        process.env['NODE_ENV'] || 'production',
      ),
    },
  },
  treeshake: true,
}

export const configs: ReadonlyArray<
  RolldownOptions & { output: OutputOptions }
> = [buildConfig]
