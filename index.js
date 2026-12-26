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
 * keeps its LAN authority. The plugin registers every exposed authority with
 * the running Connection service and advertises one of its LAN URLs, so the
 * operator only configures the admitted source ranges.
 *
 * Every relay belongs to this plugin's fiber: disabling or removing the row
 * stops accepting and destroys the sockets it still holds, while the GUI keeps
 * serving its own listener.
 */
import net from 'node:net'
import os from 'node:os'
import dgram from 'node:dgram'
import z from '@deepseek-ai/schemastery'

const DEFAULT_PORT = 3080
const DEFAULT_MAX_CONNECTIONS = 128
const DENY_LOG_INTERVAL_MS = 2000
const AUTO_REFRESH_MS = 15_000
const CIDR_PATTERN = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\/(?:[1-9]|1\d|2\d|3[0-2]))?$/

/**
 * Row configuration. `allow` is volatile so the settings form can read and
 * save it without restarting the plugin; the relay then updates its admission
 * list in place. Listening is automatic by default, so changing the allowed
 * source ranges needs no other configuration edit. `listen` remains available
 * only when `autoListen` is turned off.
 */
export const Config = z.object({
  listen: z.array(z.string()).default([]),
  autoListen: z.boolean().default(true),
  allow: z.array(z.string().pattern(CIDR_PATTERN)).default([]).volatile(),
  port: z.number().step(1).min(1).max(65535),
  logDenied: z.boolean().default(true),
  maxConnections: z.number().step(1).min(1).default(DEFAULT_MAX_CONNECTIONS),
  upstreamHost: z.string(),
  upstreamPort: z.number().step(1).min(1).max(65535),
})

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
 * @param {unknown} config - the row's config value; `allow` may be a volatile
 *   reference (`{ get() }`) after activation.
 * @param {{ protocol: string, host: string, port: number } | undefined} origin - the listener origin, when known.
 * @returns {{ allow: Array<{ network: number, mask: number }>, listen: string[], autoListen: boolean, port: number, upstreamHost: string, upstreamPort: number, logDenied: boolean, maxConnections: number }} effective settings.
 */
function readSettings(config, origin) {
  const entries = config !== null && typeof config === 'object' ? config : {}
  const allowValue = entries.allow !== null && typeof entries.allow === 'object' && typeof entries.allow.get === 'function'
    ? entries.allow.get()
    : entries.allow
  const allow = parseCidrs(allowValue ?? [])
  const autoListen = entries.autoListen !== false
  const listen = entries.listen ?? []
  if (!autoListen) {
    if (!Array.isArray(listen)) throw new Error('lan-subnet-access: listen must be a list of local IPv4 addresses')
    for (const address of listen) {
      if (typeof address !== 'string' || parseIPv4(address) === undefined) {
        throw new Error(`lan-subnet-access: listen entry ${JSON.stringify(address)} is not an IPv4 address literal`)
      }
    }
  }
  const port = entries.port ?? origin?.port ?? DEFAULT_PORT
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('lan-subnet-access: port must be an integer from 1 to 65535')
  const maxConnections = entries.maxConnections ?? DEFAULT_MAX_CONNECTIONS
  if (!Number.isInteger(maxConnections) || maxConnections < 1) throw new Error('lan-subnet-access: maxConnections must be a positive integer')
  return {
    allow,
    listen: autoListen ? [] : listen,
    autoListen,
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
 * @returns {{ protocol: string, host: string, port: number } | undefined} protocol, host and port, or undefined when unavailable.
 */
function readOrigin(webServer, warn) {
  try {
    const origin = new URL(webServer.getOrigin())
    const port = origin.port === '' ? (origin.protocol === 'https:' ? 443 : 80) : Number(origin.port)
    const host = origin.hostname.startsWith('[') ? origin.hostname.slice(1, -1) : origin.hostname
    return { protocol: origin.protocol, host, port }
  } catch (error) {
    warn(`lan-subnet-access: cannot read the GUI listener origin (${error instanceof Error ? error.message : String(error)}), assuming ${DEFAULT_PORT}`)
    return undefined
  }
}

/**
 * Choose the addresses to expose. Automatic mode uses every non-loopback,
 * non-link-local IPv4 address on this machine, because `allow` filters source
 * addresses and must not also determine which local interfaces exist. Explicit
 * mode uses the configured `listen` list.
 * @param {string[]} configured - configured `listen` entries, used when automatic mode is off.
 * @param {boolean} autoListen - whether to expose every local LAN IPv4 address.
 * @param {string | undefined} bindHost - the listener's own bind address, never exposed twice.
 * @returns {string[]} local addresses to listen on.
 */
export function resolveListen(configured, autoListen, bindHost) {
  const candidates = autoListen
    ? Object.values(os.networkInterfaces()).flat()
      .filter((entry) => entry !== undefined && entry.family === 'IPv4' && !entry.internal)
      .map((entry) => entry.address)
      .filter((address) => !address.startsWith('169.254.'))
    : configured
  return [...new Set(candidates)].filter((address) => address !== bindHost)
}

/**
 * Whether one Connection trusted-host entry names a loopback authority.
 * @param {string} entry - bare `host` or `host:port` authority.
 * @returns {boolean} true for localhost, 127.0.0.0/8, or ::1.
 */
export function isLoopbackAuthority(entry) {
  try {
    const hostname = new URL(`http://${String(entry).trim()}`).hostname.toLowerCase()
    return hostname === 'localhost' || hostname === '[::1]' || hostname === '::1' || hostname.startsWith('127.')
  } catch (_error) {
    return false
  }
}

/**
 * Ask the OS which source address it would use for the default route. A UDP
 * connect only selects a route and sends no packet; if there is no default
 * route, the callback resolves undefined and the caller uses a fallback.
 * @returns {Promise<string | undefined>} local IPv4 address on the default route.
 */
function discoverPrimaryIPv4() {
  return new Promise((resolve) => {
    const socket = dgram.createSocket('udp4')
    let settled = false
    let timer
    const finish = (address) => {
      if (settled) return
      settled = true
      if (timer !== undefined) clearTimeout(timer)
      try { socket.close() } catch (_error) { /* already closed */ }
      resolve(address)
    }
    timer = setTimeout(() => finish(undefined), 1000)
    if (typeof timer.unref === 'function') timer.unref()
    socket.once('error', () => finish(undefined))
    socket.once('connect', () => {
      try {
        const address = socket.address().address
        finish(typeof address === 'string' ? address : undefined)
      } catch (_error) {
        finish(undefined)
      }
    })
    try {
      socket.connect(53, '8.8.8.8')
    } catch (_error) {
      finish(undefined)
    }
  })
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
 * @returns {{ updateAllow: (allow: Array<{ network: number, mask: number }>) => void, close: () => void }} the relay handle; closing it stops accepting and destroys its sockets.
 */
function createRelay({ address, port, upstreamHost, upstreamPort, allow: initialAllow, logDenied, maxConnections, warn, note }) {
  const sockets = new Set()
  const connections = new Map()
  let allow = initialAllow
  let deniedSinceLog = 0
  let lastDeniedLog = 0

  const server = net.createServer((socket) => {
    sockets.add(socket)
    socket.once('close', () => {
      sockets.delete(socket)
      connections.delete(socket)
    })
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
    connections.set(socket, { upstream, source })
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
    /**
     * Replace the admitted source ranges and drop connections whose source is
     * no longer allowed, so a revoked subnet loses its established relays too.
     * @param {Array<{ network: number, mask: number }>} nextAllow - admitted ranges.
     */
    updateAllow: (nextAllow) => {
      allow = nextAllow
      for (const [socket, connection] of connections) {
        if (isAllowedSource(connection.source, allow)) continue
        connections.delete(socket)
        socket.destroy()
        connection.upstream.destroy()
      }
    },
    close: () => {
      server.close()
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      connections.clear()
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
    const relays = new Map()
    const connection = ctx.connection
    const trustedHosts = connection !== undefined && Array.isArray(connection.trustedHosts)
      ? connection.trustedHosts
      : undefined
    const authorityHosts = new Set()
    let warnedTrusted = false
    let problem = ''

    const warnTrustedOnce = (message) => {
      if (warnedTrusted) return
      warnedTrusted = true
      warn(message)
    }
    const noteProblem = (message) => {
      if (message === '') {
        problem = ''
        return
      }
      if (message === problem) return
      problem = message
      warn(message)
    }
    const closeAll = () => {
      for (const relay of relays.values()) relay.close()
      relays.clear()
    }
    const refreshRemoteAuthorities = () => {
      if (connection === undefined || trustedHosts === undefined || typeof connection.allowsRemoteAuthorities !== 'boolean') return
      try {
        connection.allowsRemoteAuthorities = trustedHosts.some((entry) => !isLoopbackAuthority(entry))
      } catch (error) {
        warnTrustedOnce(`lan-subnet-access: cannot update the Connection remote-authority flag (${error instanceof Error ? error.message : String(error)})`)
      }
    }
    const clearAuthorityHosts = () => {
      if (trustedHosts === undefined) return
      try {
        for (const entry of [...authorityHosts]) {
          const index = trustedHosts.indexOf(entry)
          if (index >= 0) trustedHosts.splice(index, 1)
          authorityHosts.delete(entry)
        }
      } catch (error) {
        warnTrustedOnce(`lan-subnet-access: cannot update Connection trusted hosts (${error instanceof Error ? error.message : String(error)})`)
      }
      refreshRemoteAuthorities()
    }
    const syncAuthorityHosts = (addresses, port) => {
      if (trustedHosts === undefined) {
        warnTrustedOnce('lan-subnet-access: this DSH version does not expose Connection trusted hosts for automatic update; add the exposed address:port values to Connection trustedHosts manually')
        return
      }
      const desired = new Set(addresses.map((address) => `${address}:${port}`))
      try {
        for (const entry of [...authorityHosts]) {
          if (desired.has(entry)) continue
          const index = trustedHosts.indexOf(entry)
          if (index >= 0) trustedHosts.splice(index, 1)
          authorityHosts.delete(entry)
        }
        for (const entry of desired) {
          if (trustedHosts.includes(entry)) continue
          trustedHosts.push(entry)
          authorityHosts.add(entry)
        }
      } catch (error) {
        warnTrustedOnce(`lan-subnet-access: cannot update Connection trusted hosts (${error instanceof Error ? error.message : String(error)}); add the exposed address:port values to Connection trustedHosts manually`)
      }
      refreshRemoteAuthorities()
    }

    let visibleUrl
    let loggedUrl = ''
    let wrappedWebApp
    let wrappedOriginal
    let wrappedFunction
    let warnedAdvertiseService
    const warnAdvertiseOnce = (service, message) => {
      if (warnedAdvertiseService === service) return
      warnedAdvertiseService = service
      warn(message)
    }
    const noteAdvertised = (url) => {
      const next = url ?? ''
      if (next === loggedUrl) return
      loggedUrl = next
      if (next !== '') ctx.logger.info(`lan-subnet-access: LAN URL ${next}`)
    }
    const restoreAdvertised = () => {
      if (wrappedWebApp !== undefined && wrappedWebApp.getAdvertisedUrl === wrappedFunction) {
        try {
          wrappedWebApp.getAdvertisedUrl = wrappedOriginal
        } catch (error) {
          warnAdvertiseOnce(wrappedWebApp, `lan-subnet-access: cannot restore the advertised Web URL (${error instanceof Error ? error.message : String(error)})`)
        }
      }
      wrappedWebApp = undefined
      wrappedOriginal = undefined
      wrappedFunction = undefined
    }
    const ensureAdvertisedWrapper = () => {
      const service = ctx.get('webApp')
      if (service === wrappedWebApp) {
        if (service === undefined || service.getAdvertisedUrl === wrappedFunction) return
        wrappedWebApp = undefined
        wrappedOriginal = undefined
        wrappedFunction = undefined
      } else {
        restoreAdvertised()
      }
      if (service === undefined || typeof service.getAdvertisedUrl !== 'function') return
      const original = service.getAdvertisedUrl
      const wrapper = function (...args) {
        return visibleUrl ?? original.apply(this, args)
      }
      try {
        service.getAdvertisedUrl = wrapper
        wrappedWebApp = service
        wrappedOriginal = original
        wrappedFunction = wrapper
      } catch (error) {
        warnAdvertiseOnce(service, `lan-subnet-access: cannot override the advertised Web URL (${error instanceof Error ? error.message : String(error)})`)
      }
    }
    let advertisedGeneration = 0
    const syncAdvertised = (addresses, port, protocol, autoListen) => {
      ensureAdvertisedWrapper()
      const generation = ++advertisedGeneration
      if (addresses.length === 0) {
        visibleUrl = undefined
        noteAdvertised(visibleUrl)
        return
      }
      const scheme = protocol === 'https:' ? 'https:' : 'http:'
      visibleUrl = `${scheme}//${addresses[0]}:${port}/`
      noteAdvertised(visibleUrl)
      if (!autoListen) return
      void discoverPrimaryIPv4().then((primary) => {
        if (generation !== advertisedGeneration) return
        if (primary !== undefined && addresses.includes(primary)) {
          visibleUrl = `${scheme}//${primary}:${port}/`
          noteAdvertised(visibleUrl)
        }
      })
    }
    const rewriteEntryUrls = (baseUrl, entries) => {
      if (visibleUrl === undefined || !Array.isArray(entries)) return
      let baseOrigin
      let advertised
      try {
        baseOrigin = new URL(baseUrl).origin
        advertised = new URL(visibleUrl)
      } catch (_error) {
        return
      }
      if (baseOrigin === advertised.origin) return
      const rewrite = (entry) => {
        if (entry === null || typeof entry !== 'object' || typeof entry.url !== 'string') return
        let url
        try {
          url = new URL(entry.url)
        } catch (_error) {
          return
        }
        if (url.origin !== baseOrigin) return
        url.protocol = advertised.protocol
        url.host = advertised.host
        entry.url = url.href
      }
      for (const entry of entries) rewrite(entry)
      const originalPush = entries.push
      if (typeof originalPush === 'function') {
        try {
          entries.push = function (...items) {
            for (const item of items) rewrite(item)
            return originalPush.apply(this, items)
          }
        } catch (_error) {
          // A frozen entries array already holds every contributor's URL.
        }
      }
    }

    const sync = () => {
      let settings
      try {
        settings = readSettings(config, origin)
      } catch (error) {
        noteProblem(`lan-subnet-access: cannot apply configuration (${error instanceof Error ? error.message : String(error)}); nothing is exposed`)
        closeAll()
        clearAuthorityHosts()
        syncAdvertised([], 0, origin?.protocol ?? 'http:', false)
        return
      }
      const { allow } = settings
      const protocol = origin?.protocol ?? 'http:'
      if (allow.length === 0) {
        noteProblem('lan-subnet-access: allow is empty, so nothing is exposed; add the CIDR ranges to admit')
        closeAll()
        clearAuthorityHosts()
        syncAdvertised([], settings.port, protocol, false)
        return
      }
      const addresses = resolveListen(settings.listen, settings.autoListen, origin?.host)
      for (const [address, relay] of relays) {
        if (addresses.includes(address)) continue
        relay.close()
        relays.delete(address)
      }
      if (addresses.length === 0) {
        noteProblem(settings.autoListen
          ? 'lan-subnet-access: this machine has no non-loopback IPv4 address to expose'
          : 'lan-subnet-access: listen is empty and autoListen is disabled; nothing is exposed')
        clearAuthorityHosts()
        syncAdvertised([], settings.port, protocol, false)
        return
      }
      noteProblem('')
      for (const address of addresses) {
        const existing = relays.get(address)
        if (existing !== undefined) {
          existing.updateAllow(allow)
          continue
        }
        relays.set(address, createRelay({
          address,
          port: settings.port,
          upstreamHost: settings.upstreamHost,
          upstreamPort: settings.upstreamPort,
          allow,
          logDenied: settings.logDenied,
          maxConnections: settings.maxConnections,
          warn,
          note: (message) => ctx.logger.info(message),
        }))
      }
      syncAuthorityHosts(addresses, settings.port)
      syncAdvertised(addresses, settings.port, protocol, settings.autoListen)
    }

    sync()
    const refresh = setInterval(sync, AUTO_REFRESH_MS)
    if (typeof refresh.unref === 'function') refresh.unref()
    ctx.inject(['webApp'], (scope) => {
      scope.effect(() => {
        sync()
        return () => {}
      }, 'lan-subnet-access: advertise the LAN URL once webApp is ready')
    })
    const off = ctx.on('loader/volatile-update', sync)
    const offEntryUrl = ctx.on('webserver/entry-url', rewriteEntryUrls)
    return () => {
      off()
      offEntryUrl()
      clearInterval(refresh)
      advertisedGeneration += 1
      closeAll()
      clearAuthorityHosts()
      restoreAdvertised()
    }
  })
}

/** Wait for the Web carrier and Connection before reading their services. */
export const inject = ['webServer', 'connection']
