import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-dns-list')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.onConnect, 'function')
    assert.equal(typeof plugin.ipQuery, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-dns-list')
    const esm = await import('haraka-plugin-dns-list')
    assert.equal(plugin.onConnect, esm.onConnect)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-dns-list/config/dns-list.ini'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
