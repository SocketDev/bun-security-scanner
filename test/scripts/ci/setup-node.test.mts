import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterEach, beforeEach, describe, expect, it } from 'bun:test'

const nodeVersion = execFileSync('node', ['--version'], {
  encoding: 'utf8',
}).trim()
const nodePath = execFileSync('node', ['-p', 'process.execPath'], {
  encoding: 'utf8',
}).trim()
const script = fileURLToPath(
  new URL('../../../scripts/ci/setup-node.mjs', import.meta.url),
)
let directory: string

beforeEach(() => {
  directory = mkdtempSync(path.join(tmpdir(), 'action-node-test-'))
})

afterEach(() => {
  rmSync(directory, { recursive: true, force: true })
})

function run(pin: string, args: string[] = []) {
  const githubPath = path.join(directory, 'github-path')
  writeFileSync(path.join(directory, '.node-version'), pin)
  const result = spawnSync(nodePath, [...args, script], {
    cwd: directory,
    encoding: 'utf8',
    env: {
      ...process.env,
      RUNNER_TEMP: directory,
      GITHUB_PATH: githubPath,
      RUNNER_TOOL_CACHE: '',
    },
  })
  return { result, githubPath }
}

describe('pinned Node setup', () => {
  it('adds the existing exact Node version to GITHUB_PATH', () => {
    const { result, githubPath } = run(`${nodeVersion}\n`)
    expect(result.status, result.stderr).toBe(0)
    expect(readFileSync(githubPath, 'utf8').trim()).toBe(path.dirname(nodePath))
  })

  it('rejects a floating pin without adding a path', () => {
    const { result, githubPath } = run('26.x')
    expect(result.status).toBe(1)
    expect(result.stderr).toContain(
      '.node-version must contain an exact X.Y.Z version',
    )
    expect(existsSync(githubPath)).toBe(false)
  })

  it('rejects an archive whose digest differs from the official manifest', () => {
    const mock = `globalThis.fetch = async (url) => {
      const asset = url.split('/').at(-1);
      if (asset === 'SHASUMS256.txt') {
        const os = process.platform === 'win32' ? 'win' : process.platform;
        const extension = process.platform === 'win32' ? 'zip' : 'tar.gz';
        return new Response('0'.repeat(64) + '  node-v0.0.0-' + os + '-' + process.arch + '.' + extension + '\\n');
      }
      return new Response('wrong archive bytes');
    };`
    const url = `data:text/javascript;base64,${Buffer.from(mock).toString('base64')}`
    const { result, githubPath } = run('0.0.0', ['--import', url])
    expect(result.status).toBe(1)
    expect(result.stderr).toContain('SHA-256 verification failed')
    expect(existsSync(githubPath)).toBe(false)
  })
})
