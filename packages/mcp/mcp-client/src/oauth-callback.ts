/** Browser-facing OAuth callback paths and redirect URIs. */
import { createHash } from 'node:crypto'
import type { Context } from '@deepseek-ai/cordis'
import type { CredentialKey } from '@deepseek-ai/dsh-credentials'
import { McpLocalError } from './diagnostic.ts'

/** The subset of the Web app service that supplies the browser-facing root. */
interface AdvertisedWebApp {
  getAdvertisedUrl(): string
}

/**
 * The origin-root callback path of one OAuth grant.
 * @param credentialKey - the grant's credential record address.
 * @returns the path below the Web server origin, including its credential-key digest.
 */
export function oauthCallbackPath(credentialKey: CredentialKey): string {
  return '/mcp/oauth/callback/' + createHash('sha256').update(credentialKey).digest('hex')
}

/**
 * The browser-facing OAuth redirect URI of one grant.
 * @param ctx - the Host context with a Web server and, when one is mounted, a Web app publishing its advertised root.
 * @param credentialKey - the grant's credential record address.
 * @returns the advertised root with the callback path appended, preserving any mount prefix.
 * @throws when no Web server is loaded.
 */
export function oauthRedirectUri(ctx: Context, credentialKey: CredentialKey): URL {
  const webServer = ctx.get('webServer') as { getOrigin(): string } | undefined
  if (webServer === undefined) throw new McpLocalError('MCP OAuth callback requires a Web server', 'MCP_OAUTH_FAILED')
  const webApp = ctx.get('webApp') as AdvertisedWebApp | undefined
  const root = new URL(webApp === undefined ? webServer.getOrigin() : webApp.getAdvertisedUrl())
  if (!root.pathname.endsWith('/')) root.pathname += '/'
  return new URL(oauthCallbackPath(credentialKey).slice(1), root)
}
