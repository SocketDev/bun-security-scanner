import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { afterEach, expect, test } from 'bun:test'

const roots: string[] = []
afterEach(() => {
  for (const root of roots.splice(0))
    rmSync(root, { force: true, recursive: true })
})

const script = fileURLToPath(
  new URL('../../../scripts/ci/resolve-release-tag.mjs', import.meta.url),
)

function repository(version: string, tag: string) {
  const root = mkdtempSync(path.join(os.tmpdir(), 'resolve-release-tag-test-'))
  roots.push(root)
  const output = path.join(root, 'github-output')
  writeFileSync(output, '')
  function git(args: string[]) {
    const result = spawnSync('git', args, { cwd: root, encoding: 'utf8' })
    if (result.status !== 0) throw new Error(result.stderr)
    return result.stdout.trim()
  }
  git(['init', '--quiet'])
  git(['config', 'user.email', 'release-test@example.invalid'])
  git(['config', 'user.name', 'Release Workflow Test'])
  git(['config', 'commit.gpgsign', 'false'])
  git(['config', 'tag.gpgSign', 'false'])
  writeFileSync(path.join(root, 'package.json'), JSON.stringify({ version }))
  git(['add', 'package.json'])
  git(['commit', '--quiet', '-m', 'tagged release'])
  const taggedCommit = git(['rev-parse', 'HEAD'])
  git(['tag', tag])
  return { root, output, taggedCommit }
}

function run(root: string, output: string, env: Record<string, string>) {
  return spawnSync('node', [script], {
    cwd: root,
    encoding: 'utf8',
    env: { ...process.env, GITHUB_OUTPUT: output, ...env },
  })
}

test('writes version from the historical tagged manifest, not the later checkout', async () => {
  const workflow = await Bun.file('.github/workflows/release-github.yml').text()
  expect(workflow).toContain('node scripts/ci/resolve-release-tag.mjs')
  const { root, output, taggedCommit } = repository('1.2.3', 'v1.2.3')
  writeFileSync(
    path.join(root, 'package.json'),
    JSON.stringify({ version: '9.9.9' }),
  )
  const add = spawnSync('git', ['add', 'package.json'], { cwd: root })
  expect(add.status).toBe(0)
  const commit = spawnSync(
    'git',
    ['commit', '--quiet', '-m', 'later manifest'],
    { cwd: root },
  )
  expect(commit.status).toBe(0)

  const result = run(root, output, { INPUT_TAG: 'v1.2.3', REF_NAME: 'v9.9.9' })
  expect(result.status).toBe(0)
  expect(readFileSync(output, 'utf8')).toBe('tag=v1.2.3\nversion=1.2.3\n')
  const tagCommit = spawnSync(
    'git',
    ['rev-parse', 'refs/tags/v1.2.3^{commit}'],
    {
      cwd: root,
      encoding: 'utf8',
    },
  )
  expect(tagCommit.stdout.trim()).toBe(taggedCommit)
})

test('rejects a tag whose tagged package version does not match', () => {
  const { root, output } = repository('1.2.4', 'v1.2.3')
  const result = run(root, output, { INPUT_TAG: 'v1.2.3', REF_NAME: 'v1.2.3' })
  expect(result.status).toBe(1)
  expect(result.stderr).toContain(
    'does not match the package version at that tag',
  )
  expect(readFileSync(output, 'utf8')).toBe('')
})

test('rejects a missing tag and accepts the ref name when input tag is empty', () => {
  const { root, output } = repository('1.2.3', 'v1.2.3')
  const missing = run(root, output, { INPUT_TAG: 'v8.0.0', REF_NAME: 'v1.2.3' })
  expect(missing.status).toBe(1)
  expect(missing.stderr).toContain('not present in this checkout')
  expect(readFileSync(output, 'utf8')).toBe('')

  const fallback = run(root, output, { INPUT_TAG: '', REF_NAME: 'v1.2.3' })
  expect(fallback.status).toBe(0)
  expect(readFileSync(output, 'utf8')).toBe('tag=v1.2.3\nversion=1.2.3\n')
})
