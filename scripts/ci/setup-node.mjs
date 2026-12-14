import { execFile as execFileCallback } from 'node:child_process'
import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import {
  access,
  appendFile,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import process from 'node:process'
import { promisify } from 'node:util'

const execFile = promisify(execFileCallback)
const DIST = 'https://nodejs.org/dist'
const VERSION_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/

function fail(message) {
  throw new Error(`[setup-node] ${message}`)
}

function assetFor(version, platform, arch) {
  const osName = { linux: 'linux', darwin: 'darwin', win32: 'win' }[platform]
  if (!osName || !['x64', 'arm64'].includes(arch))
    fail(`unsupported runner ${platform}/${arch}`)
  const root = `node-v${version}-${osName}-${arch}`
  return { root, file: `${root}.${platform === 'win32' ? 'zip' : 'tar.gz'}` }
}

async function download(url) {
  const response = await fetch(url, {
    redirect: 'error',
    signal: AbortSignal.timeout(120_000),
  })
  if (!response.ok) fail(`download failed (${response.status}): ${url}`)
  return Buffer.from(await response.arrayBuffer())
}

function checksum(text, asset) {
  const found = text.split(/\r?\n/).flatMap(line => {
    const match = /^([a-f\d]{64})\s+\*?(\S+)\s*$/i.exec(line)
    return match?.[2] === asset ? [match[1].toLowerCase()] : []
  })
  if (found.length !== 1)
    fail(`could not find a unique SHA-256 checksum for ${asset}`)
  return found[0]
}

function nodeExecutable(bin) {
  return path.join(bin, process.platform === 'win32' ? 'node.exe' : 'node')
}

async function extract(archive, destination) {
  const windows = process.platform === 'win32'
  const executable = windows
    ? path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'tar.exe')
    : 'tar'
  await execFile(
    executable,
    [
      windows ? '-xf' : '-xzf',
      archive,
      '-C',
      destination,
      '--no-same-owner',
      '--no-same-permissions',
    ],
    { timeout: 120_000 },
  )
}

async function checkNodeBin(bin, version) {
  if (!path.isAbsolute(bin) || /[\r\n]/.test(bin)) return false
  try {
    const executable = nodeExecutable(bin)
    await access(executable, constants.X_OK)
    const { stdout } = await execFile(executable, ['--version'], {
      timeout: 5_000,
    })
    return stdout.trim() === `v${version}`
  } catch {
    return false
  }
}

async function tryExisting(version) {
  const current = path.dirname(process.execPath)
  if (
    process.version === `v${version}` &&
    (await checkNodeBin(current, version))
  ) {
    return current
  }

  const toolCache = process.env.RUNNER_TOOL_CACHE
  if (toolCache) {
    const cache = path.join(toolCache, 'node', version, process.arch)
    const bin = process.platform === 'win32' ? cache : path.join(cache, 'bin')
    if (await checkNodeBin(bin, version)) return bin
  }
  return null
}

async function install(version, runnerTemp, githubPath) {
  const { root, file } = assetFor(version, process.platform, process.arch)
  const existing = await tryExisting(version)
  if (existing) {
    await appendFile(githubPath, `${existing}${os.EOL}`)
    return
  }
  const release = `${DIST}/v${version}`
  const sums = await download(`${release}/SHASUMS256.txt`)
  const bytes = await download(`${release}/${file}`)
  const expected = checksum(sums.toString('utf8'), file)
  if (createHash('sha256').update(bytes).digest('hex') !== expected)
    fail(`SHA-256 verification failed for ${file}`)
  await mkdir(runnerTemp, { recursive: true })
  const work = await mkdtemp(path.join(runnerTemp, 'socket-node-'))
  try {
    const archive = path.join(work, file)
    await writeFile(archive, bytes)
    await extract(archive, work)
    const rootDir = path.join(work, root)
    const bin =
      process.platform === 'win32' ? rootDir : path.join(rootDir, 'bin')
    if (!(await checkNodeBin(bin, version)))
      fail(`installed Node did not report v${version}`)
    await rm(archive)
    await appendFile(githubPath, `${bin}${os.EOL}`)
  } catch (error) {
    await rm(work, { force: true, recursive: true })
    throw error
  }
}

try {
  const wanted = (await readFile(path.resolve('.node-version'), 'utf8'))
    .trim()
    .replace(/^v/, '')
  if (!VERSION_RE.test(wanted))
    fail('.node-version must contain an exact X.Y.Z version')
  const { RUNNER_TEMP: runnerTemp, GITHUB_PATH: githubPath } = process.env
  if (
    !runnerTemp ||
    !path.isAbsolute(runnerTemp) ||
    /[\r\n]/.test(runnerTemp) ||
    !githubPath ||
    !path.isAbsolute(githubPath) ||
    /[\r\n]/.test(githubPath)
  ) {
    fail('RUNNER_TEMP and GITHUB_PATH must be set to absolute paths')
  }
  await install(wanted, runnerTemp, githubPath)
  process.stdout.write(`[setup-node] ready with Node.js ${wanted}\n`)
} catch (error) {
  process.stderr.write(
    `${error instanceof Error ? error.message : String(error)}\n`,
  )
  process.exitCode = 1
}
