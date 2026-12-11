// dns-lists plugin

import { Resolver, NOTFOUND, TIMEOUT } from 'node:dns/promises'
import { createRequire } from 'node:module'
import net from 'node:net'

import * as net_utils from '@haraka/net-utils'

// redis is optional: Haraka provides it, and stats loads it on demand
const require = createRequire(import.meta.url)
const dns = new Resolver({ timeout: 25000, tries: 1 })

// ::ffff:1.2.3.4 -> 1.2.3.4 ; pass-through otherwise. Node reports such
// addresses as IPv6, which makes DNSBL queries reverse-nibble them.
function normalizeIP(ip) {
  if (!net.isIPv6(ip)) return ip
  const m = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip)
  return m && net.isIPv4(m[1]) ? m[1] : ip
}

let redis_client

export function register() {
  this.load_config()

  if (this.cfg.main.periodic_checks) {
    this.check_zones(this.cfg.main.periodic_checks)
  }

  this.register_hook('connect', 'onConnect')

  if (this.cfg['ips.backscatterer.org'].enable) {
    this.register_hook('mail', 'check_backscatterer')
  }

  // IMPORTANT: don't run this on hook_rcpt else we're an open relay...
  if (this.cfg['list.dnswl.org'].ok_helo) {
    this.register_hook('helo', 'check_dnswl')
    this.register_hook('ehlo', 'check_dnswl')
  }
  if (this.cfg['list.dnswl.org'].ok_mail) {
    this.register_hook('mail', 'check_dnswl')
  }
}

export function load_config() {
  this.cfg = this.config.get(
    'dns-list.ini',
    {
      booleans: [
        '-stats.enable',
        '*.reject',
        '*.ipv6',
        '*.loopback_is_rejected',
        '-ips.backscatterer.org.enable',
        '-list.dnswl.org.ok_helo',
        '-list.dnswl.org.ok_mail',
      ],
    },
    () => {
      this.load_config()
    },
  )

  const zones = this.cfg.main.zones ?? ''
  this.cfg.main.zones = new Set(
    (Array.isArray(zones) ? zones : zones.split(/[\s,;]+/)).filter(Boolean),
  )

  // Compatibility with old-plugin
  for (const z of this.config.get('dnsbl.zones', 'list')) {
    this.cfg.main.zones.add(z)
  }
  for (const z of this.config.get('dnswl.zones', 'list')) {
    this.cfg.main.zones.add(z)
    if (this.cfg[z] === undefined) this.cfg[z] = {}
    this.cfg[z].type = 'allow'
  }

  if (this.cfg.main.periodic_checks < 5) {
    this.zones = this.cfg.main.zones
  } else {
    // a config reload keeps zones that already passed check_zones()
    const active = this.zones ?? new Set()
    this.zones = new Set([...this.cfg.main.zones].filter((z) => active.has(z)))
  }

  // zones that responded with a rate-limit code (e.g. Spamhaus 127.255.255.x
  // when queried from a public/cloud resolver). Surfaced separately from
  // disabled zones so tests + callers can distinguish "blocked from this
  // network" from "list is broken" or "not listed".
  this.rate_limited = new Set()
}

/**
 * @param {any} connection
 * @returns {boolean} the connection is private, or no zone is active
 */
export function should_skip(connection) {
  if (!connection) return true

  if (connection.remote.is_private) {
    connection.results.add(this, {
      skip: `private: ${connection.remote.ip}`,
      emit: true,
    })
    return true
  }

  if (this.zones.size === 0) {
    connection.results.add(this, { err: `no zones` })
    return true
  }

  return false
}

export async function eachActiveDnsList(connection, zone, nextOnce) {
  const ip = normalizeIP(connection.remote.ip)

  if (net.isIPv6(ip) && this.cfg[zone]?.ipv6 === false) {
    connection.results.add(this, { skip: `${zone}: ipv6 disabled` })
    return
  }

  const ips = await this.lookup(ip, zone)
  if (!ips) return this.handleNoLookupResult(connection, zone)

  for (const i of ips) {
    if (this.cfg[zone]?.[i])
      connection.results.add(this, { msg: this.cfg[zone][i] })
  }

  const type = this.getListType(zone)
  if (type === 'allow') return this.handleAllowMatch(connection, zone, nextOnce)
  if (type === 'karma')
    return this.handleKarmaMatch(connection, zone, ips, nextOnce)
  this.handleBlockMatch(connection, zone, nextOnce)
}

export function handleNoLookupResult(connection, zone) {
  if (this.rate_limited.has(zone)) {
    connection.results.add(this, { skip: `rate_limited:${zone}` })
    return
  }
  if (this.getListType(zone) === 'block')
    connection.results.add(this, { pass: zone })
}

export function handleAllowMatch(connection, zone, nextOnce) {
  connection.notes.dnswl = true
  connection.results.add(this, { pass: zone })
  nextOnce(OK, [zone])
}

export function handleKarmaMatch(connection, zone, ips, nextOnce) {
  if (ips.includes('127.0.0.1')) {
    connection.results.add(this, { pass: zone })
    return
  }
  if (ips.includes('127.0.0.2')) {
    connection.results.add(this, { fail: zone })
    this.maybeRejectFirst(zone, nextOnce)
    return
  }
  connection.results.add(this, { msg: zone })
}

export function handleBlockMatch(connection, zone, nextOnce) {
  connection.results.add(this, { fail: zone })
  this.maybeRejectFirst(zone, nextOnce)
}

// When search=first and the zone is configured to reject, signal nextOnce
// to short-circuit the remaining lookups with a DENY.
export function maybeRejectFirst(zone, nextOnce) {
  if (this.getListReject(zone) && this.cfg.main.search === 'first') {
    nextOnce(DENY, [zone])
  }
}

export function onConnect(next, connection) {
  if (this.should_skip(connection)) return next()

  let calledNext = false
  const nextOnce = (code, zones) => {
    if (calledNext) return
    calledNext = true
    connection.results.add(this, { emit: true })
    if (code === undefined || zones === undefined) return next()
    // with OK, Haraka sends msg as the 220 banner in place of the greeting
    if (code === OK) return next(OK)
    next(
      code,
      `host [${connection.remote.ip}] is listed on ${zones.join(', ')}`,
    )
  }

  const promises = []
  for (const zone of this.zones) {
    promises.push(this.eachActiveDnsList(connection, zone, nextOnce))
  }

  Promise.all(promises)
    .then(() => {
      const failed = connection.results.get(this)?.fail || []
      const rejectable = failed.filter((z) => this.getListReject(z))
      if (rejectable.length) {
        nextOnce(DENY, rejectable)
        return
      }
      nextOnce()
    })
    .catch((err) => {
      connection.results.add(this, { err })
      nextOnce()
    })
}

export function check_dnswl(next, connection) {
  if (connection.notes.dnswl) return next(OK)
  next()
}

export async function check_backscatterer(next, connection, params) {
  if (!this.cfg['ips.backscatterer.org'].enable) return next()

  const user = params[0]?.user ? params[0].user.toLowerCase() : null
  if (!(!user || user === 'postmaster')) return next()

  const ip = normalizeIP(connection.remote.ip)
  if (net.isIPv6(ip) && this.cfg['ips.backscatterer.org'].ipv6 === false) {
    return next()
  }

  try {
    const a = await this.lookup(ip, 'ips.backscatterer.org')
    if (a)
      return next(
        DENY,
        `Host ${connection.remote.host} [${connection.remote.ip}] is listed by ips.backscatterer.org`,
      )
  } catch (err) {
    connection.logerror(this, err)
  }
  next()
}

/**
 * @param {string} ip IPv4 or IPv6 address
 * @param {string} zone DNS list zone
 * @returns {string} the fully qualified DNS list query name
 */
export function ipQuery(ip, zone) {
  ip = normalizeIP(ip)

  // ::FFFF:7F00:2 -> 2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.$zone.
  if (net.isIPv6(ip)) return [net_utils.ipv6_reverse(ip), zone, ''].join('.')

  // 1.2.3.4 -> 4.3.2.1.$zone.
  if (net.isIPv4(ip))
    return [ip.split('.').reverse().join('.'), zone, ''].join('.')

  throw new Error(`invalid IP: ${ip}`)
}

/**
 * @param {string} ip
 * @param {string} zone
 * @returns {Promise<string[] | undefined>} the A records of a listed IP
 */
export async function lookup(ip, zone) {
  if (!ip || !zone) throw new Error(`lookup: invalid request`)

  let start
  if (this.cfg.stats.enable) {
    this.init_redis()
    start = new Date().getTime()
  }

  try {
    const query = this.ipQuery(ip, zone)
    const a = await dns.resolve4(query, 'A')

    this.stats_incr_zone(null, zone, start)

    if (this.hasSpecialResults(zone, a)) return

    return a
  } catch (err) {
    this.stats_incr_zone(err, zone, start)

    if (err.code === NOTFOUND) return // unlisted, not an error

    if (err.code === TIMEOUT) {
      this.disable_zone(zone, err.code)
      return
    }

    this.logerror(`${zone} lookup error: ${err}`)
  }
}

/**
 * @param {string} zone
 * @param {string[] | undefined} a A records returned by the zone
 * @returns {boolean} the zone answered with an error code and is now disabled
 */
export function hasSpecialResults(zone, a) {
  // This should *never* happen on a proper DNS list
  if (
    a &&
    a.find((rec) => {
      return rec.split('.')[0] !== '127'
    })
  ) {
    this.disable_zone(zone, a)
    return true
  }

  if (/spamhaus/.test(zone)) {
    // https://www.spamhaus.org/news/article/807/using-our-public-mirrors-check-your-return-codes-now
    if (
      a?.includes('127.255.255.252') ||
      a?.includes('127.255.255.254') ||
      a?.includes('127.255.255.255')
    ) {
      this.rate_limited?.add(zone)
      this.disable_zone(zone, a)
      return true
    }
  }

  // https://www.dnswl.org/?page_id=15
  if ('list.dnswl.org' === zone && a?.includes('127.0.0.255')) {
    this.disable_zone(zone, a)
    return true
  }

  return false
}

export function stats_incr_zone(err, zone, start) {
  if (!this.cfg.stats.enable || !redis_client) return

  const client = redis_client
  const rkey = `dns-list-stat:${zone}`
  const elapsed = new Date().getTime() - start
  const onError = (e) => this.logdebug(`stats ${rkey}: ${e}`)
  client.hIncrBy(rkey, 'TOTAL', 1).catch(onError)
  const foo = err ? err.code : 'LISTED'
  client.hIncrBy(rkey, foo, 1).catch(onError)
  client
    .hGet(rkey, 'AVG_RT')
    .then((rt) => {
      const avg = parseInt(rt)
        ? (parseInt(elapsed) + parseInt(rt)) / 2
        : parseInt(elapsed)
      return client.hSet(rkey, 'AVG_RT', avg)
    })
    .catch(onError)
}

/**
 * @param {any} [redis] the redis module, loaded on demand when omitted
 */
export function init_redis(redis) {
  if (redis_client) return

  try {
    redis ??= require('redis')
  } catch (err) {
    this.logerror(`stats disabled: ${err.message}`)
    this.cfg.stats.enable = false
    return
  }

  const ep = net_utils.endpoint(this.cfg.stats.redis_host || '127.0.0.1', 6379)
  if (ep instanceof Error) {
    this.logerror(`Invalid redis_host: ${ep.message}`)
    return
  }

  const client = redis.createClient({
    socket: { host: ep.host, port: ep.port },
  })
  // without an error listener, a failed connect is an uncaught exception
  client.on('error', (err) => {
    this.logerror(`Redis error: ${err}`)
    if (redis_client === client) redis_client = null
    client.disconnect().catch(() => {})
  })
  redis_client = client
  client.connect().catch(() => {})
}

/**
 * @param {string} zone
 * @returns {string} block, allow, or karma
 */
export function getListType(zone) {
  if (this.cfg[zone] === undefined) return 'block'
  return this.cfg[zone]?.type || 'block'
}

/**
 * @param {string} zone
 * @returns {boolean} a listing on the zone rejects the connection
 */
export function getListReject(zone) {
  if (this.cfg[zone]?.reject === undefined) return true
  return this.cfg[zone].reject
}

export async function checkZonePositive(zone, ip) {
  // RFC 5782 § 5
  // IPv4-based DNSxLs MUST contain an entry for 127.0.0.2 for testing purposes.

  const query = this.ipQuery(ip, zone)
  try {
    const a = await dns.resolve4(query, 'A')
    if (a) return true
    this.logwarn(`${query}\tno response`)
    this.disable_zone(zone, a)
  } catch (err) {
    this.logerror(`${query} -> ${err}`)
  }
  return false
}

export async function checkZoneNegative(zone, ip) {
  // RFC 5782 § 5
  // IPv4-based DNSxLs MUST NOT contain an entry for 127.0.0.1.

  // skip this test for DNS lists that don't follow the RFC
  if (this.cfg[zone]?.loopback_is_rejected) return true

  const query = this.ipQuery(ip, zone)
  try {
    const a = await dns.resolve4(query, 'A')
    if (a) this.disable_zone(zone, a) // listing 127.0.0.1 is invalid per RFC
  } catch (err) {
    switch (err.code) {
      case NOTFOUND:
        return true
      case TIMEOUT:
        this.disable_zone(zone, err.code)
        return false
    }
    this.logerror(`${query} -> got err ${err}`)
  }
  return false
}

/**
 * @param {string} zone
 * @returns {Promise<boolean>} the zone answers per RFC 5782 and is now enabled
 */
export async function check_zone(zone) {
  if (!(await this.checkZonePositive(zone, '127.0.0.2'))) return false
  if (!(await this.checkZoneNegative(zone, '127.0.0.1'))) return false

  this.enable_zone(zone)

  if (this.cfg[zone]?.ipv6 === true) {
    await this.checkZonePositive(zone, '::FFFF:7F00:2')
    await this.checkZoneNegative(zone, '::FFFF:7F00:1')
  }

  return true
}

/**
 * @param {number | string} [interval] minutes between re-tests, minimum 5
 * @returns {Promise<void>}
 */
export async function check_zones(interval) {
  if (interval) interval = parseInt(interval)

  const promises = []
  for (const zone of this.cfg.main.zones) {
    promises.push(this.check_zone(zone))
  }

  try {
    await Promise.all(promises)
  } catch (err) {
    console.error(err)
  }

  if (interval && interval >= 5 && !this._interval) {
    this.loginfo(`will re-test list zones every ${interval} minutes`)
    this._interval = setInterval(
      () => {
        this.check_zones()
      },
      interval * 60 * 1000,
    )

    this._interval.unref() // don't block node process from exiting
  }
}

export function shutdown() {
  clearInterval(this._interval)
  if (!redis_client) return
  redis_client.quit().catch(() => {})
  redis_client = null
}

/**
 * @param {string} zone
 */
export function enable_zone(zone) {
  if (!zone) return false
  const type = this.getListType(zone)

  if (!this.zones.has(zone)) {
    this.loginfo(`enabling ${type} zone ${zone}`)
    this.zones.add(zone)
  }
}

/**
 * @param {string} [zone]
 * @param {unknown} [result] logged as the reason
 * @returns {boolean} the zone was active and is now disabled
 */
export function disable_zone(zone, result) {
  if (!zone) return false
  const type = this.getListType(zone)

  if (!this.zones.has(zone)) return false

  this.logwarn(`disabling ${type} zone '${zone}' ${result ? result : ''}`)
  this.zones.delete(zone)
  return true
}
