import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { expect, it } from 'bun:test'

it('fails without the locked Bun binary before adding tools to PATH', () => {
  const directory = mkdtempSync(join(tmpdir(), 'bun-ci-tools-'))
  try {
    const source = new URL('../../../.github/actions/setup-tools/', import.meta.url)
    for (const name of ['expose-tools.mjs', 'package-lock.json']) {
      copyFileSync(new URL(name, source), join(directory, name))
    }
    const githubPath = join(directory, 'github-path')
    const env = { ...process.env, GITHUB_PATH: githubPath }
    delete env.NODE_OPTIONS
    const result = spawnSync('node', [
      '--permission',
      '--allow-fs-read=*',
      '--allow-fs-write=' + directory,
      join(directory, 'expose-tools.mjs'),
    ], {
      encoding: 'utf8',
      env,
    })

    expect(result.status).toBe(1)
    expect(result.stderr).toContain('Missing locked Bun binary')
    expect(existsSync(githubPath)).toBe(false)
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
})
