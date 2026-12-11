import * as dnsList from 'haraka-plugin-dns-list'

const query: string = dnsList.ipQuery('192.0.2.1', 'zen.spamhaus.org')
const listed: Promise<string[] | undefined> = dnsList.lookup(
  '192.0.2.1',
  'zen.spamhaus.org',
)
const working: Promise<boolean> = dnsList.check_zone('zen.spamhaus.org')
const checked: Promise<void> = dnsList.check_zones(30)
const disabled: boolean = dnsList.disable_zone('zen.spamhaus.org', 'timeout')
const skip: boolean = dnsList.should_skip({})
const type: string = dnsList.getListType('list.dnswl.org')
const reject: boolean = dnsList.getListReject('list.dnswl.org')
const special: boolean = dnsList.hasSpecialResults('zen.spamhaus.org', [
  '127.255.255.254',
])

const hooks: Array<(...args: any[]) => unknown> = [
  dnsList.register,
  dnsList.load_config,
  dnsList.onConnect,
  dnsList.check_dnswl,
  dnsList.check_backscatterer,
  dnsList.eachActiveDnsList,
  dnsList.handleNoLookupResult,
  dnsList.handleAllowMatch,
  dnsList.handleKarmaMatch,
  dnsList.handleBlockMatch,
  dnsList.maybeRejectFirst,
  dnsList.stats_incr_zone,
  dnsList.init_redis,
  dnsList.checkZonePositive,
  dnsList.checkZoneNegative,
  dnsList.enable_zone,
  dnsList.shutdown,
]

// @ts-expect-error ipQuery needs an IP and a zone
dnsList.ipQuery('192.0.2.1')

export {
  query,
  listed,
  working,
  checked,
  disabled,
  skip,
  type,
  reject,
  special,
  hooks,
}
