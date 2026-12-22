import type { Plugin } from 'rolldown'
import { isRetiredApiToken } from '../../../src/retired-api-token.mts'

const SDK_ENTRY = /[/\\]@socketsecurity[/\\]sdk[/\\]dist[/\\]index\.js$/u
const TOKEN_DECLARATION = /^const SOCKET_PUBLIC_API_TOKEN = ("(sktsec_[\w-]+)");$/mu

export function createRetiredSdkTokenPlugin(tokenGuardPath: string): Plugin {
  return {
    name: 'remove-retired-sdk-token',
    transform(code, id) {
      if (!SDK_ENTRY.test(id)) {
        return
      }
      const declaration = TOKEN_DECLARATION.exec(code)
      const literal = declaration?.[1]
      const token = declaration?.[2]
      if (!literal || !token || !isRetiredApiToken(token)) {
        return
      }

      // Use the scanner's existing rejection check without embedding the old key.
      const comparison = 'trimmedToken === ' + literal
      if (!code.includes(comparison)) {
        this.error('The Socket SDK retired-token check changed. Update the scanner build.')
      }
      const updated = code
        .replace(TOKEN_DECLARATION, 'const SOCKET_PUBLIC_API_TOKEN = "";')
        .replace(comparison, 'isRetiredSdkToken(trimmedToken)')
      return (
        'import { isRetiredApiToken as isRetiredSdkToken } from ' +
        JSON.stringify(tokenGuardPath) +
        ';\n' +
        updated
      )
    },
    generateBundle(_options, bundle) {
      for (const output of Object.values(bundle)) {
        if (output.type !== 'chunk') {
          continue
        }
        for (const match of output.code.matchAll(/sktsec_[\w-]+/gu)) {
          if (isRetiredApiToken(match[0])) {
            this.error('The scanner bundle still contains the retired Socket API key.')
          }
        }
      }
    },
  }
}
