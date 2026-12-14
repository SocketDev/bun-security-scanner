import { execFileSync } from 'node:child_process'
import { appendFileSync } from 'node:fs'
import path from 'node:path'
import process from 'node:process'

function git(...args) {
  return execFileSync('git', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  }).trim()
}

function resolveTagCommit(tag) {
  const ref = `refs/tags/${tag}`
  try {
    git('check-ref-format', ref)
    return git('rev-parse', '--verify', `${ref}^{commit}`)
  } catch {
    throw new Error('Release tag is not present in this checkout.')
  }
}

try {
  const tag = process.env.INPUT_TAG || process.env.REF_NAME || ''
  const commit = resolveTagCommit(tag)
  const { version } = JSON.parse(git('show', `${commit}:package.json`))
  if (typeof version !== 'string' || tag !== `v${version}`) {
    throw new Error(
      'Release tag does not match the package version at that tag.',
    )
  }
  const output = process.env.GITHUB_OUTPUT
  if (!output || !path.isAbsolute(output) || /[\r\n]/.test(output)) {
    throw new Error('GITHUB_OUTPUT must be an absolute path.')
  }
  appendFileSync(output, `tag=${tag}\nversion=${version}\n`)
} catch (error) {
  console.error(
    `::error::${error instanceof Error ? error.message : String(error)}`,
  )
  process.exitCode = 1
}
