// socket-lint: mirror-exempt — verifies built scanner HTTP transports with mocked providers.
import { expect, test } from 'bun:test'
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { retiredApiTokenFixture } from './retired-api-token.fixture.mts'
import { scannerTransportTests } from './repo/_shared/scanner-transport.mts'

const distEntry = path.join(import.meta.dir, '..', 'dist', 'index.js')
let importCounter = 0
scannerTransportTests({
  name: 'dist scanner transport',
  available: existsSync(distEntry),
  async loadScanner() {
    const { scanner } = await import(
      `${distEntry}?transport-test=${importCounter++}`
    )
    return scanner as Bun.Security.Scanner
  },
})

test.skipIf(!existsSync(distEntry))('the scanner bundle omits the retired API key', () => {
  expect(readFileSync(distEntry, 'utf8').includes(retiredApiTokenFixture)).toBe(false)
})
