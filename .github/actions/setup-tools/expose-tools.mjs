import { spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { EOL } from 'node:os'
import { join } from 'node:path'

const modules = join(import.meta.dirname, 'node_modules')
const platform = process.platform === 'win32' ? 'windows' : process.platform
const arch = process.arch === 'arm64' ? 'aarch64' : process.arch
const libc = process.platform === 'linux' && !process.report.getReport().header.glibcVersionRuntime
  ? '-musl'
  : ''
const pkg = `@oven/bun-${platform}-${arch}${libc}`
const lock = JSON.parse(readFileSync(new URL('./package-lock.json', import.meta.url), 'utf8'))
const expected = lock.packages[`node_modules/${pkg}`]
if (!expected?.integrity) {
  throw new Error(`Bun has no locked binary for ${platform}/${arch}${libc}`)
}

const bunBin = join(modules, pkg, 'bin')
const bun = join(bunBin, process.platform === 'win32' ? 'bun.exe' : 'bun')
if (!existsSync(bun)) {
  throw new Error(`Missing locked Bun binary (${pkg}@${expected.version})`)
}
const version = spawnSync(bun, ['--version'], { encoding: 'utf8' })
if (version.status !== 0 || version.stdout.trim() !== expected.version) {
  throw new Error(`Could not run the locked Bun binary (${pkg}@${expected.version})`)
}

const bin = realpathSync(join(modules, '.bin'))
for (const name of ['bun', 'bunx']) {
  for (const suffix of ['', '.cmd', '.ps1']) {
    rmSync(join(bin, name + suffix), { force: true })
  }
}
for (const entry of [bin, realpathSync(bunBin)]) {
  if (/[\r\n]/.test(entry)) throw new Error('Invalid tool bin path')
  appendFileSync(process.env.GITHUB_PATH, entry + EOL)
}
