import assert from 'node:assert'
import { EventEmitter } from 'node:events'
import { before, describe, it, beforeEach } from 'node:test'

import {
  assertResult,
  callConnect,
  makeConnection,
  makePlugin,
} from '@haraka/test-fixtures'

let plugin
let connection

// Spamhaus refuses queries from public/cloud DNS resolvers. Sometimes it
// returns a rate-limit code (127.255.255.252/254/255); other times the
// network gets NXDOMAIN / SERVFAIL / a quiet timeout. GitHub-hosted macOS
// runners (Azure infrastructure) are deterministically blocked. Probe with
// the canonical test IP 127.0.0.2 and consider Spamhaus reachable only when
// we get the expected positive answer back — that's the only signal that
// covers every failure mode.
// https://www.spamhaus.org/news/article/807/using-our-public-mirrors-check-your-return-codes-now
let spamhausReachable = false
let spamhausRateLimited = false

before(async () => {
  const probe = makePlugin('index', { register: false })
  probe.load_config()
  const result = await probe.lookup('127.0.0.2', 'xbl.spamhaus.org')
  spamhausReachable = Array.isArray(result) && result.length > 0
  spamhausRateLimited = probe.rate_limited.has('xbl.spamhaus.org')
})

beforeEach(() => {
  plugin = makePlugin('index', { register: false })
  plugin.load_config()
})

// node:test's t.skip() marks the test as skipped but doesn't halt execution,
// so each caller must `if (skipUnlessSpamhaus(t)) return`.
const skipUnlessSpamhaus = (t) => {
  if (spamhausReachable) return false
  t.skip(
    spamhausRateLimited
      ? 'Spamhaus rate-limits this network'
      : 'Spamhaus not reachable',
  )
  return true
}

describe('dns-list', () => {
  it('plugin loads', () => {
    assert.ok(plugin)
  })

  it('loads config/dns-list.ini', () => {
    plugin.load_config()
    assert.ok(plugin.cfg)
  })

  it('config initializes a boolean', () => {
    assert.equal(plugin.cfg.stats.enable, false, plugin.cfg)
    assert.equal(plugin.cfg['ips.backscatterer.org'].enable, false)
  })

  it('sets up a connection', () => {
    connection = makeConnection({})
    assert.ok(connection.server)
  })

  it('sets up a transaction', () => {
    connection = makeConnection({ withTxn: true })
    assert.ok(connection.transaction.header)
  })
})

describe('lookup', () => {
  it('Spamcop, test IPv4', async () => {
    const a = await plugin.lookup('127.0.0.2', 'bl.spamcop.net')
    assert.deepStrictEqual(['127.0.0.2'], a)
  })

  it('Spamcop, unlisted IPv6', async () => {
    const r = await plugin.lookup('::1', 'bl.spamcop.net')
    assert.deepStrictEqual(undefined, r)
  })

  it('b.barracudacentral.org, unlisted IPv6', async () => {
    const r = await plugin.lookup('::1', 'b.barracudacentral.org')
    assert.deepStrictEqual(undefined, r)
  })

  it('Spamcop, unlisted IPv4', async () => {
    const a = await plugin.lookup('127.0.0.1', 'bl.spamcop.net')
    assert.deepStrictEqual(undefined, a)
  })

  it('CBL', { timeout: 3000 }, async (t) => {
    if (skipUnlessSpamhaus(t)) return
    const a = await plugin.lookup('127.0.0.2', 'xbl.spamhaus.org')
    assert.deepStrictEqual(a, ['127.0.0.4'])
  })
})

describe('check_zone', () => {
  it('tests DNS list bl.spamcop.net', async () => {
    const r = await plugin.check_zone('bl.spamcop.net')
    assert.deepStrictEqual(r, true)
  })

  it('tests DNS list zen.spamhaus.org', { timeout: 3000 }, async (t) => {
    if (skipUnlessSpamhaus(t)) return
    const r = await plugin.check_zone('zen.spamhaus.org')
    assert.deepStrictEqual(r, true)
  })

  it(
    'tests DNS list hostkarma.junkemailfilter.com',
    { timeout: 3000 },
    async () => {
      const r = await plugin.check_zone('hostkarma.junkemailfilter.com')
      assert.deepStrictEqual(r, true)
    },
  )
})

describe('check_zones', { timeout: 29000 }, () => {
  it('tests each block list', async () => {
    await plugin.check_zones(8000)
  })
})

describe('onConnect', () => {
  beforeEach(() => {
    connection = makeConnection({ ip: '127.0.0.1' })
  })

  it('onConnect 127.0.0.1', async () => {
    plugin.zones = new Set(['bl.spamcop.net', 'list.dnswl.org'])
    const { rc: code, msg } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, undefined)
    assert.strictEqual(msg, undefined)
  })

  it('onConnect 127.0.0.2', async () => {
    connection = makeConnection({ ip: '127.0.0.2' })
    plugin.zones = new Set(['bl.spamcop.net', 'list.dnswl.org'])
    const { rc: code, msg } = await callConnect(plugin, connection, 'onConnect')
    if (code === OK) {
      assert.strictEqual(code, OK)
      assert.strictEqual(msg, undefined)
    } else {
      assert.strictEqual(code, DENY)
      assert.strictEqual(msg, 'host [127.0.0.2] is listed on bl.spamcop.net')
    }
  })

  it('Spamcop + CBL', async (t) => {
    if (skipUnlessSpamhaus(t)) return
    connection = makeConnection({ ip: '127.0.0.2' })
    plugin.zones = new Set(['bl.spamcop.net', 'xbl.spamhaus.org'])
    const { rc: code, msg } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, DENY)
    assert.ok(/is listed on/.test(msg))
  })

  it('Spamcop + CBL + negative result', async () => {
    plugin.zones = new Set(['bl.spamcop.net', 'xbl.spamhaus.org'])
    const { rc: code, msg } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, undefined)
    assert.strictEqual(msg, undefined)
  })

  it('IPv6 addresses supported', async () => {
    connection = makeConnection({ ip: '::1' })
    plugin.zones = new Set(['bl.spamcop.net', 'xbl.spamhaus.org'])
    const { rc: code, msg } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, undefined)
    assert.strictEqual(msg, undefined)
  })

  it('rate-limited Spamhaus zone records skip:rate_limited', async (t) => {
    if (!spamhausRateLimited) {
      t.skip('only runs when Spamhaus returns a rate-limit code')
      return
    }
    connection = makeConnection({ ip: '127.0.0.2' })
    plugin.zones = new Set(['xbl.spamhaus.org'])
    const { rc: code } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, undefined)
    assertResult(connection, plugin, 'skip', /^rate_limited:/)
  })
})

describe('first', () => {
  beforeEach(() => {
    plugin.cfg.main.search = 'first'
    plugin.zones = new Set(['xbl.spamhaus.org', 'bl.spamcop.net'])
    connection = makeConnection({ ip: '127.0.0.1' })
  })

  it('positive result', async (t) => {
    if (skipUnlessSpamhaus(t)) return
    connection = makeConnection({ ip: '127.0.0.2' })
    const { rc: code, msg } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, DENY)
    assert.ok(/is listed on/.test(msg))
  })

  it('negative result', async () => {
    const { rc: code, msg } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, undefined)
    assert.strictEqual(msg, undefined)
  })
})

describe('disable_zone', () => {
  it('empty request', () => {
    assert.strictEqual(plugin.disable_zone(), false)
  })

  it('testbl1, no zones', () => {
    plugin.zones = new Set()
    assert.strictEqual(plugin.disable_zone('testbl1', 'test result'), false)
  })

  it('testbl1, zones miss', () => {
    plugin.zones = new Set(['testbl2'])
    assert.strictEqual(plugin.disable_zone('testbl1', 'test result'), false)
    assert.strictEqual(plugin.zones.size, 1)
  })

  it('testbl1, zones hit', () => {
    plugin.zones = new Set(['testbl1'])
    assert.strictEqual(plugin.disable_zone('testbl1', 'test result'), true)
    assert.strictEqual(plugin.zones.size, 0)
  })
})

describe('ipQuery', () => {
  it('reverses IPv4 octets', () => {
    assert.strictEqual(
      plugin.ipQuery('1.2.3.4', 'zen.spamhaus.org'),
      '4.3.2.1.zen.spamhaus.org.',
    )
  })

  it('normalizes IPv4-mapped IPv6 before reversing', () => {
    assert.strictEqual(
      plugin.ipQuery('::ffff:1.2.3.4', 'zen.spamhaus.org'),
      '4.3.2.1.zen.spamhaus.org.',
    )
  })

  it('throws on invalid IP, message includes the IP', () => {
    assert.throws(
      () => plugin.ipQuery('not-an-ip', 'z'),
      /invalid IP: not-an-ip/,
    )
  })
})

describe('should_skip', () => {
  it('records err when zones set is empty', () => {
    connection = makeConnection({ ip: '127.0.0.1' })
    plugin.zones = new Set()
    assert.strictEqual(plugin.should_skip(connection), true)
    assertResult(connection, plugin, 'err', /no zones/)
  })
})

describe('eachActiveDnsList ipv6 policy', () => {
  it('skips IPv6 client on a zone with ipv6=false', async () => {
    connection = makeConnection({ ip: '2001:db8::1' })
    plugin.cfg['fake.zone'] = { ipv6: false }
    let dnsCalled = false
    plugin.lookup = async () => {
      dnsCalled = true
    }
    await plugin.eachActiveDnsList(connection, 'fake.zone', () => {})
    assert.strictEqual(dnsCalled, false)
    assertResult(connection, plugin, 'skip', /ipv6 disabled/)
  })
})

describe('reject=false', () => {
  it('records fail but does not DENY in search=all', async () => {
    connection = makeConnection({ ip: '127.0.0.2' })
    plugin.cfg.main.search = 'all'
    plugin.cfg['informational.zone'] = { type: 'block', reject: false }
    plugin.zones = new Set(['informational.zone'])
    plugin.lookup = async () => ['127.0.0.2']
    const { rc: code, msg } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, undefined)
    assert.strictEqual(msg, undefined)
    assertResult(connection, plugin, 'fail', /^informational\.zone$/)
  })

  it('does not DENY in search=first either', async () => {
    connection = makeConnection({ ip: '127.0.0.2' })
    plugin.cfg.main.search = 'first'
    plugin.cfg['informational.zone'] = { type: 'block', reject: false }
    plugin.zones = new Set(['informational.zone'])
    plugin.lookup = async () => ['127.0.0.2']
    const { rc: code } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, undefined)
  })
})

describe('load_config', () => {
  it('adds legacy dnsbl.zones and dnswl.zones by name', () => {
    const legacy = makePlugin('index', {
      register: false,
      configDir: 'test/fixtures/legacy',
    })
    legacy.load_config()
    assert.deepStrictEqual(
      [...legacy.cfg.main.zones],
      ['bl.example.com', 'old-bl.example.com', 'old-wl.example.com'],
    )
    assert.strictEqual(legacy.getListType('old-wl.example.com'), 'allow')
  })

  it('a reload keeps zones that passed checks active', () => {
    plugin.zones.add('bl.spamcop.net')
    plugin.load_config()
    assert.ok(plugin.zones.has('bl.spamcop.net'))
  })
})

describe('onConnect errors', () => {
  it('calls next when a lookup throws', { timeout: 2000 }, async () => {
    connection = makeConnection({ ip: '192.0.2.1' })
    connection.remote.ip = ''
    plugin.zones = new Set(['bl.example.com'])
    const { rc: code } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, undefined)
    assertResult(connection, plugin, 'err', /invalid request/)
  })

  it('allow listing keeps the default banner', async () => {
    connection = makeConnection({ ip: '192.0.2.1' })
    plugin.cfg['allow.example.com'] = { type: 'allow' }
    plugin.zones = new Set(['allow.example.com'])
    plugin.lookup = async () => ['127.0.0.2']
    const { rc: code, msg } = await callConnect(plugin, connection, 'onConnect')
    assert.strictEqual(code, OK)
    assert.strictEqual(msg, undefined)
  })
})

describe('stats', () => {
  const fakeRedis = () => {
    const calls = { createClient: [], hIncrBy: [] }
    const client = new EventEmitter()
    client.connect = async () => {}
    client.disconnect = async () => {}
    client.quit = async () => {}
    client.hIncrBy = async (...args) => calls.hIncrBy.push(args)
    client.hGet = async () => null
    client.hSet = async () => {}
    return {
      calls,
      client,
      createClient: (...args) => {
        calls.createClient.push(args)
        return client
      },
    }
  }

  beforeEach(() => {
    plugin.cfg.stats.enable = true
  })

  it('ignores stats without a redis client', () => {
    plugin.shutdown()
    plugin.cfg.stats.redis_host = 'invalid:host:name'
    plugin.init_redis(fakeRedis())
    assert.doesNotThrow(() => plugin.stats_incr_zone(null, 'z', Date.now()))
  })

  it('connects to redis_host', () => {
    const redis = fakeRedis()
    plugin.cfg.stats.redis_host = '[::1]:6380'
    plugin.init_redis(redis)
    plugin.shutdown()
    assert.deepStrictEqual(redis.calls.createClient, [
      [{ socket: { host: '::1', port: 6380 } }],
    ])
  })

  it('a redis error stops stats', () => {
    const redis = fakeRedis()
    plugin.init_redis(redis)
    redis.client.emit('error', new Error('ECONNREFUSED'))
    plugin.stats_incr_zone(null, 'z', Date.now())
    assert.deepStrictEqual(redis.calls.hIncrBy, [])
  })
})
