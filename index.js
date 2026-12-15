/**
 * LAN subnet access for the DSH Web GUI.
 *
 * The Web GUI listener binds one concrete interface address (a wildcard bind is
 * rejected at load), so one process cannot serve two LAN segments by itself,
 * and its browser trust fence matches authorities, not source addresses. This
 * plugin adds one plain TCP relay per configured local address, forwards each
 * accepted connection to the listener's own origin, and admits a connection
 * only when the peer address falls inside one of the configured CIDR ranges.
 *
 * Host and Origin headers pass through unchanged: a remote browser therefore
 * keeps its LAN authority, and that authority must appear in the Connection
 * row's `trustedHosts` (the bundle patch supplies it).
 *
 * Every relay belongs to this plugin's fiber: disabling or removing the row
 * stops accepting and destroys the sockets it still holds, while the GUI keeps
 * serving its own listener.
 */
import net from 'node:net'
import os from 'node:os'

const DEFAULT_PORT = 3080
const DEFAULT_MAX_CONNECTIONS = 128
const DENY_LOG_INTERVAL_MS = 2000

/**
 * Parse one CIDR entry into its IPv4 network and mask. Prefix 0 is refused: it
 * would silently turn "the listed networks" into "any IPv4 source", which is a
 * configuration mistake rather than an intended deployment.
 * @param {string} entry - `a.b.c.d` or `a.b.c.d/prefix`.
 * @returns {{ network: number, mask: number } | undefined} undefined when the entry is not IPv4 CIDR.
 */
export function parseCidr(entry) {
  if (typeof entry !== 'string') return undefined
  const parts = entry.trim().split('/')
  if (parts.length > 2) return undefined
  const base = parseIPv4(parts[0])
  if (base === undefined) return undefined
  const prefixText = parts[1]
  if (prefixText === undefined) return { network: base, mask: 0xFFFFFFFF }
  if (!/^(0|[1-9]\d?)$/.test(prefixText)) return undefined
  const prefix = Number(prefixText)
  if (prefix < 1 || prefix > 32) return undefined
  const mask = (0xFFFFFFFF << (32 - prefix)) >>> 0
  return { network: (base & mask) >>> 0, mask }
}

/**
 * Parse every configured CIDR entry; a malformed entry is a configuration
 * error rather than a silently narrowed or widened allow list.
 * @param {unknown} entries - configured `allow` value.
 * @returns {Array<{ network: number, mask: number }>} parsed ranges.
 */
export function parseCidrs(entries) {
  if (!Array.isArray(entries)) throw new Error('lan-subnet-access: allow must be a list of IPv4 CIDR ranges')
  return entries.map((entry) => {
    const range = parseCidr(entry)
    if (range === undefined) {
      throw new Error(`lan-subnet-access: allow entry ${JSON.stringify(entry)} is not an IPv4 address or a CIDR range with prefix 1-32`)
    }
    return range
  })
}

/**
 * Whether one peer address falls inside any of the parsed ranges. IPv4-mapped
 * IPv6 peers are unwrapped first; any other address (including bare IPv6) is
 * outside IPv4 ranges and is refused.
 * @param {string | undefined} address - socket peer address.
 * @param {Array<{ network: number, mask: number }>} ranges - parsed ranges.
 * @returns {boolean} true only when the address is inside a range.
 */
export function isAllowedSource(address, ranges) {
  const ip = normalizeSource(address)
  if (ip === undefined) return false
  const value = parseIPv4(ip)
  if (value === undefined) return false
  return ranges.some(({ network, mask }) => ((value & mask) >>> 0) === network)
}

/**
 * Unwrap the IPv4-mapped IPv6 form Node reports for some peers.
 * @param {string | undefined} address - socket peer address.
 * @returns {string | undefined} bare IPv4 text when the address is IPv4 or an IPv4-mapped IPv6 address.
 */
function normalizeSource(address) {
  if (typeof address !== 'string' || address === '') return undefined
  const lower = address.toLowerCase()
  return lower.startsWith('::ffff:') ? lower.slice('::ffff:'.length) : lower
}

/**
 * Parse dotted-quad IPv4 text into an unsigned 32-bit number. Leading zeros are
 * refused: `net` reads them differently from this parser, so accepting them
 * would mean silently binding or admitting a different address than written.
 * @param {string | undefined} text - candidate address text.
 * @returns {number | undefined} the address value, or undefined when unparsable.
 */
function parseIPv4(text) {
  if (typeof text !== 'string') return undefined
  const parts = text.split('.')
  if (parts.length !== 4) return undefined
  let value = 0
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return undefined
    const octet = Number(part)
    if (octet > 255) return undefined
    value = value * 256 + octet
  }
  return value
}

/**
 * Read the row's config, rejecting typos instead of narrowing the policy.
 * @param {unknown} config - the row's config value.
 * @param {{ host: string, port: number } | undefined} origin - the listener origin, when known.
 * @returns {{ allow: Array<{ network: number, mask: number }>, listen: string[], port: number, upstreamHost: string, upstreamPort: number, logDenied: boolean, maxConnections: number }} effective settings.
 */
function readSettings(config, origin) {
  const entries = config !== null && typeof config === 'object' ? config : {}
  const allow = parseCidrs(entries.allow ?? [])
  const listen = entries.listen ?? []
  if (!Array.isArray(listen)) throw new Error('lan-subnet-access: listen must be a list of local IPv4 addresses')
  for (const address of listen) {
    if (typeof address !== 'string' || parseIPv4(address) === undefined) {
      throw new Error(`lan-subnet-access: listen entry ${JSON.stringify(address)} is not an IPv4 address literal`)
    }
  }
  const port = entries.port ?? origin?.port ?? DEFAULT_PORT
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('lan-subnet-access: port must be an integer from 1 to 65535')
  const maxConnections = entries.maxConnections ?? DEFAULT_MAX_CONNECTIONS
  if (!Number.isInteger(maxConnections) || maxConnections < 1) throw new Error('lan-subnet-access: maxConnections must be a positive integer')
  return {
    allow,
    listen: listen,
    port,
    upstreamHost: typeof entries.upstreamHost === 'string' ? entries.upstreamHost : origin?.host ?? '127.0.0.1',
    upstreamPort: entries.upstreamPort ?? origin?.port ?? DEFAULT_PORT,
    logDenied: entries.logDenied !== false,
    maxConnections,
  }
}

/**
 * Read the listener's own origin, so the relay needs no duplicate port config.
 * @param {{ getOrigin?: () => string }} webServer - the Web carrier service.
 * @param {(message: string) => void} warn - warning sink.
 * @returns {{ host: string, port: number } | undefined} host and port, or undefined when unavailable.
 */
function readOrigin(webServer, warn) {
  try {
    const origin = new URL(webServer.getOrigin())
    const port = origin.port === '' ? (origin.protocol === 'https:' ? 443 : 80) : Number(origin.port)
    const host = origin.hostname.startsWith('[') ? origin.hostname.slice(1, -1) : origin.hostname
    return { host, port }
  } catch (error) {
    warn(`lan-subnet-access: cannot read the GUI listener origin (${error instanceof Error ? error.message : String(error)}), assuming ${DEFAULT_PORT}`)
    return undefined
  }
}

/**
 * Choose the addresses to expose: the configured ones, otherwise every local
 * IPv4 address that already sits inside the allow list.
 * @param {string[]} configured - configured `listen` entries.
 * @param {Array<{ network: number, mask: number }>} allow - parsed ranges.
 * @param {string | undefined} bindHost - the listener's own bind address, never exposed twice.
 * @returns {string[]} local addresses to listen on.
 */
function resolveListen(configured, allow, bindHost) {
  const candidates = configured.length > 0
    ? configured
    : Object.values(os.networkInterfaces()).flat()
      .filter((entry) => entry !== undefined && entry.family === 'IPv4' && !entry.internal)
      .map((entry) => entry.address)
      .filter((address) => isAllowedSource(address, allow))
  return [...new Set(candidates)].filter((address) => address !== bindHost)
}

/**
 * Build one TCP relay. A refused source is closed before any upstream socket is
 * created; accepted connections are piped byte for byte, so HTTP, WebSocket
 * upgrades, and long-lived event streams pass through unchanged.
 * @param {object} options - relay settings.
 * @param {string} options.address - local IPv4 address to listen on.
 * @param {number} options.port - local port to listen on.
 * @param {string} options.upstreamHost - listener host to forward to.
 * @param {number} options.upstreamPort - listener port to forward to.
 * @param {Array<{ network: number, mask: number }>} options.allow - admitted source ranges.
 * @param {boolean} options.logDenied - whether to log refused sources.
 * @param {number} options.maxConnections - concurrent connections this relay accepts.
 * @param {(message: string) => void} options.warn - warning sink.
 * @param {(message: string) => void} options.note - informational sink.
 * @returns {{ close: () => void }} the relay handle; closing it stops accepting and destroys its sockets.
 */
function createRelay({ address, port, upstreamHost, upstreamPort, allow, logDenied, maxConnections, warn, note }) {
  const sockets = new Set()
  let deniedSinceLog = 0
  let lastDeniedLog = 0

  const server = net.createServer((socket) => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    const source = normalizeSource(socket.remoteAddress) ?? 'unknown'
    if (!isAllowedSource(source, allow)) {
      if (logDenied) {
        deniedSinceLog += 1
        const now = Date.now()
        if (now - lastDeniedLog >= DENY_LOG_INTERVAL_MS) {
          warn(`lan-subnet-access: refused ${deniedSinceLog} connection(s) from ${source} on ${address}:${port} (outside the allow list)`)
          lastDeniedLog = now
          deniedSinceLog = 0
        }
      }
      socket.destroy()
      return
    }
    const upstream = net.connect({ host: upstreamHost, port: upstreamPort })
    sockets.add(upstream)
    upstream.once('close', () => sockets.delete(upstream))
    // Both directions end gracefully, so a slow reader still receives the tail
    // of a response; an error tears the pair down.
    upstream.on('error', () => { socket.destroy(); upstream.destroy() })
    socket.on('error', () => { upstream.destroy(); socket.destroy() })
    socket.on('close', () => upstream.end())
    upstream.on('close', () => socket.end())
    socket.pipe(upstream)
    upstream.pipe(socket)
  })
  server.maxConnections = maxConnections
  server.on('error', (error) => warn(`lan-subnet-access: cannot serve ${address}:${port}: ${error.message}`))
  server.on('listening', () => note(`lan-subnet-access: relaying ${address}:${port} -> ${upstreamHost}:${upstreamPort}`))
  server.listen({ host: address, port })
  return {
    close: () => {
      server.close()
      for (const socket of sockets) socket.destroy()
      sockets.clear()
    },
  }
}

/**
 * Mount the relays for this fiber.
 * @param {object} ctx - Cordis context of this plugin row.
 * @param {unknown} config - row config.
 */
export function apply(ctx, config) {
  const warn = (message) => ctx.logger.warn(message)
  ctx.effect(() => {
    const origin = readOrigin(ctx.webServer, warn)
    const settings = readSettings(config, origin)
    if (settings.allow.length === 0) {
      warn('lan-subnet-access: allow is empty, so nothing is exposed; add the CIDR ranges to admit')
      return () => {}
    }
    const addresses = resolveListen(settings.listen, settings.allow, origin?.host)
    if (addresses.length === 0) {
      warn('lan-subnet-access: no local IPv4 address matches listen or the allow list; nothing is exposed')
      return () => {}
    }
    const relays = addresses.map((address) => createRelay({
      address,
      port: settings.port,
      upstreamHost: settings.upstreamHost,
      upstreamPort: settings.upstreamPort,
      allow: settings.allow,
      logDenied: settings.logDenied,
      maxConnections: settings.maxConnections,
      warn,
      note: (message) => ctx.logger.info(message),
    }))
    return () => {
      for (const relay of relays) relay.close()
    }
  })
}

/** Wait for the Web carrier before reading its origin. */
export const inject = ['webServer']
