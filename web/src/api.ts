// The JSON API of the server, see internal/admin. Every request carries X-Requested-With: the server refuses the
// ones without it, which a page of another site can't send.

export type AuthMode = 'key' | 'password' | 'password_otp'
// strict: the session is locked to the public IP of the login; roaming: the lock is off, it follows the device
export type LockMode = 'strict' | 'roaming'

export interface Server {
  id: number
  name: string
  interface: string
  enabled: boolean
  public_host: string
  listen_port: number
  public_port: number
  network: string
  address: string
  // "" without an IPv6 network: the IPv6 network of the tunnel and the address of the server in it
  network6: string
  address6: string
  networks: string[]
  dns: string[]
  mtu: number
  keepalive: number
  auth_mode: AuthMode
  session_timeout: number
  lock_endpoint: LockMode
  detect_copies: boolean
  block_copies: boolean
  redirect: boolean
  fallback_endpoints: string[]
  // only with a login: the peers log in from their enrolled device, and with machine_id from its computer.
  // device_approval: what the new peers get, a new device waits for an administrator to approve it
  device_binding: boolean
  machine_id: boolean
  device_approval: boolean
  // the peers reach each other, and the peers of the servers listed (by id), one way
  client_to_client: boolean
  reachable_servers: number[]
  // the networks see the address of each peer, not the one of the container; inbound: they start connections to
  // the peers too
  routed: boolean
  inbound: boolean
  // routed: what the router of the networks needs
  routes?: Route[]
  public_key: string
  login_url?: string
  peers: number
  // the peers with no user: with a login they can't log in until they get one
  peers_without_user: number
  connected: number
  sessions: number
  created_at: number
  updated_at: number
  // counts the changes made by the administrators: a form sends the one it opened with, see ApiError data of
  // 'changed'; updated_by made the latest one
  version: number
  updated_by: string
}

export type ServerInput = Pick<
  Server,
  | 'name'
  | 'enabled'
  | 'public_host'
  | 'listen_port'
  | 'public_port'
  | 'network'
  | 'network6'
  | 'networks'
  | 'dns'
  | 'mtu'
  | 'keepalive'
  | 'auth_mode'
  | 'session_timeout'
  | 'lock_endpoint'
  | 'detect_copies'
  | 'block_copies'
  | 'redirect'
  | 'fallback_endpoints'
  | 'device_binding'
  | 'machine_id'
  | 'device_approval'
  | 'client_to_client'
  | 'reachable_servers'
  | 'routed'
  | 'inbound'
> & { version?: number }

// a route to the tunnel network through the address of the container (via, "" when unknown) towards a network;
// driver: macvlan works, veth (a Docker bridge) needs the routes of the Docker host, ipvlan doesn't work
export interface Route {
  tunnel: string
  network: string
  via: string
  driver: string
  // on a Docker bridge: what the helper of compose.host-routes.yaml did. address: the Docker host, for the router
  host?: HostRoute
  // the container has no route to the network, on an internal Docker network say: the peers can't reach it
  no_route?: boolean
}

export interface HostRoute {
  state: 'off' | 'stopped' | 'pending' | 'routed' | 'failed'
  address: string
  // the address of before, when address changed: the router still has the route through it
  previous?: string
  error: string
}

// what the server proposes: free values; ipv6_off says why the tunnels can't carry IPv6, network6 is then empty
export type ServerSuggestion = ServerInput & { ipv6_off?: string }

export interface Session {
  id: number
  server_id: number
  server_name: string
  peer_id: number
  peer_name: string
  user_id: number
  username: string
  address: string
  endpoint: string
  started_at: number
  expires_at: number
  ended_at: number
  end_reason: string
  paused_at: number
}

export interface Alert {
  id: number
  peer_id: number
  peer_name: string
  server_id: number
  server_name: string
  blocked: boolean
  at: number
  kind: string
  username: string
  addresses: string[]
}

export interface Peer {
  id: number
  server_id: number
  name: string
  enabled: boolean
  user_id: number
  username: string
  address: string
  // "" when the server has no IPv6 network: the address of the IPv4 one in it
  address6: string
  public_key: string
  route_all: boolean
  // the access rules: the networks the peer reaches, [] for all the networks of its server
  access: string[]
  blocked: boolean
  alerts: number
  connected: boolean
  last_handshake: number
  endpoint: string
  // without a handshake since Authway Server started: the latest time the history saw the peer, and its public IP
  last_seen: number
  last_endpoint: string
  received: number
  sent: number
  session: Session | null
  // on a server with device binding, a new device waits for an administrator to approve it
  device_approval: boolean
  // only on a server with device binding
  device: PeerDevice | null
  created_at: number
  updated_at: number
  // counts the changes made by the administrators: a form sends the one it opened with, see ApiError data of
  // 'changed'; updated_by made the latest one
  version: number
  updated_by: string
}

// the device of a peer: enrolled, waiting for one (until enrollment_until), pending (a device logged in and waits for
// an administrator to approve it, named by key_id) or closed (an administrator allows one)
export interface PeerDevice {
  state: 'enrolled' | 'waiting' | 'pending' | 'closed'
  enrollment_until: number
  key_id?: string
  name: string
  kind: string
  // a machine ID is recorded
  machine_id: boolean
  enrolled_at: number
  last_used_at: number
  last_from: string
  // the key the peer connects with: the one of its configuration file, or the one its device made
  wireguard_key: '' | 'configuration' | 'device'
  wireguard_key_at: number
}

// a run of handshakes of a peer from one public IP
export interface Connection {
  id: number
  server_id: number
  server_name: string
  peer_id: number
  peer_name: string
  username: string
  address: string
  endpoint: string
  started_at: number
  last_seen: number
  ended_at: number
  received: number
  sent: number
  connected: boolean
}

// a row of the flow logs: the connections a peer started to one destination and port during one hour
export interface Flow {
  id: number
  // the start of the hour
  hour: number
  server_id: number
  server_name: string
  peer_id: number
  peer_name: string
  username: string
  // tcp, udp, icmp, icmpv6, or the number of another protocol
  protocol: string
  address: string
  // 0 without ports
  port: number
  // the name of the access rules that gave the address
  name: string
  connections: number
  sent: number
  received: number
  first_at: number
  last_at: number
}

// what the flow logs do
export interface FlowStatus {
  mode: FlowMode
  days: number
  recording: boolean
  error: string
  // the kernel counts the bytes of the connections
  bytes: boolean
  lost: number
  dropped: number
  rows: number
  max_rows: number
  oldest: number
}

export type FlowMode = 'off' | 'internal' | 'all'

export interface PeerInput {
  name: string
  enabled: boolean
  user_id: number
  route_all: boolean
  address?: string
  // [] for all the networks of the server
  access?: string[]
  // missing: as it is, the choice of the server for a new peer
  device_approval?: boolean
  // when edited: the version the form opened with
  version?: number
}

export interface User {
  id: number
  username: string
  full_name: string
  disabled: boolean
  totp: boolean
  // when a code of the authenticator first worked, at a login or checked by an administrator: 0 while nobody has
  // shown that the key was scanned
  totp_confirmed_at: number
  // synced from Active Directory: the username, full name and state come from there, and so does the password
  directory: boolean
  peers: string[]
  sessions: number
  created_at: number
  updated_at: number
  // counts the changes made by the administrators: a form sends the one it opened with, see ApiError data of
  // 'changed'; updated_by made the latest one
  version: number
  updated_by: string
}

export interface UserInput {
  username: string
  full_name: string
  password: string
  disabled: boolean
  // when edited: the version the form opened with
  version?: number
}

export interface EventItem {
  id: number
  at: number
  kind: string
  server_name: string
  peer_name: string
  username: string
  source: string
  detail: string
  // the administrator who made the change, for the events of the web UI
  by: string
}

// a page of a history list, and how many rows match the filter in all
export interface Page<T> {
  items: T[]
  total: number
}

// the filter of the history lists of Activity: q, the words to find; server, its id; since and until, Unix times;
// type, for the events: the ones of the web UI or of the peers
export interface HistoryFilter {
  q?: string
  server?: number
  since?: number
  until?: number
  type?: '' | 'web' | 'vpn'
  limit?: number
  offset?: number
}

export type HistoryList = 'history' | 'connections' | 'events' | 'flows'

function query(filter: HistoryFilter): string {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(filter)) {
    if (value !== undefined && value !== '' && value !== 0) {
      params.set(key, String(value))
    }
  }
  const text = params.toString()
  return text ? '?' + text : ''
}

// The System page, see internal/system: the sizes in bytes, the rates in bytes per second, the shares in percent
export type CheckStatus = 'ok' | 'warning' | 'error' | 'unknown'

export interface SystemCheck {
  id: string
  status: CheckStatus
  title: string
  detail: string
}

export interface SystemInterface {
  name: string
  kind: 'ethernet' | 'wireguard' | 'loopback' | 'other'
  up: boolean
  mtu: number
  addresses: string[]
  received: number
  sent: number
  received_bytes: number
  sent_bytes: number
  received_packets: number
  sent_packets: number
  errors: number
  drops: number
}

export interface SystemDisk {
  // data: the folder of the database; system: the root of the container, on another disk
  name: 'data' | 'system'
  path: string
  total: number
  used: number
  available: number
  inodes: number
  inodes_free: number
}

export interface SystemHA {
  mode: string
  role: string
  peer_url: string
  in_sync: boolean
  last_sync_at: number
  last_sync_error: string
  apply_error?: string
  split_brain: boolean
  servers?: number
  users?: number
  peers?: number
  sessions?: number
  admins?: number
}

export interface ResourceCounts {
  servers: number
  users: number
  peers: number
  sessions: number
  admins: number
}

export interface HAEvent {
  at: number
  kind: 'role' | 'sync' | 'error' | 'split_brain' | 'config'
  message: string
}

export interface HAPeerSummary {
  reachable: boolean
  role?: string
  in_sync: boolean
  healthy: boolean
  hash?: string
  counts?: ResourceCounts
  cert_fingerprint?: string
  seq?: number
  last_sync_at?: number
  apply_error?: string
  upgrade?: NodeUpgradeStatus
}

export interface NodeUpgradeStatus {
  ready: boolean
  repo?: string
  id?: string
  phase?: string
  tag?: string
  image?: string
  started_at?: number
  updated_at?: number
  message?: string
  error?: string
}

export interface ReleaseInfo {
  current_version?: string
  latest_version?: string
  latest_tag?: string
  update_available: boolean
  release_url?: string
  release_name?: string
  release_notes?: string
  published_at?: string
  checked_at?: number
  error?: string
}

export interface ClusterUpgradeStatus {
  id?: string
  phase: string
  tag?: string
  started_at?: number
  updated_at?: number
  message?: string
  error?: string
  local: NodeUpgradeStatus
  peer?: NodeUpgradeStatus
  release?: ReleaseInfo
}

export interface HAUpgradeInput {
  tag: string
}

export interface HAStatus {
  enabled: boolean
  source?: 'off' | 'environment' | 'ui'
  mode: string
  role: string
  self_url?: string
  peer_url: string
  interval_seconds: number
  tls_fingerprint?: string
  vip_host?: string
  vip_only: boolean
  vip_alive: boolean
  has_secret: boolean
  role_file?: string
  in_sync: boolean
  last_sync_at: number
  last_sync_error: string
  last_hash?: string
  seq?: number
  epoch?: string
  bundle_bytes?: number
  apply_error?: string
  split_brain: boolean
  local_counts: ResourceCounts
  cert_fingerprint?: string
  secrets_encrypted: boolean
  peer_warning?: string
  peer?: HAPeerSummary
  events?: HAEvent[]
}

export interface HAConfigInput {
  enabled: boolean
  self_url?: string
  peer_url: string
  secret?: string
  mode: 'auto' | 'active' | 'passive'
  interval_seconds: number
  tls_fingerprint?: string
  vip_host?: string
  vip_only: boolean
  clear_secret?: boolean
}

export interface HAPairInput extends HAConfigInput {
  peer_username?: string
  peer_password?: string
  peer_code?: string
}

export interface HATestResult {
  ok: boolean
  duration_ms: number
  error?: string
  conflict?: boolean
  unauthorized?: boolean
  peer?: HAPeerSummary
}

export interface SystemSnapshot {
  at: number
  // made up: the server doesn't run on Linux
  simulated: boolean
  host: {
    hostname: string
    kernel: string
    os: string
    timezone: string
    container: boolean
    processors: number
    uptime: number
    load: [number, number, number]
    cpu: number
    iowait: number
    memory_total: number
    memory_available: number
    swap_total: number
    swap_free: number
    clock_synced: boolean | null
  }
  authway: {
    version: string
    go_version: string
    platform: string
    started: number
    cpu: number
    memory: number
    memory_limit: number
    heap: number
    goroutines: number
    open_files: number
    max_files: number
  }
  interfaces: SystemInterface[]
  disks: SystemDisk[]
  database: { size: number; log: number }
  ip_forward: boolean | null
  ipv6_on: boolean | null
  ipv6_forward: boolean | null
  ipv6_route: boolean | null
  // max 0: unknown
  conntrack: { count: number; max: number }
  // null without HTTPS, behind a reverse proxy
  // fingerprint: the SHA-256 of the certificate as browsers show it, AB:CD:...
  certificate: { not_after: number; self_signed: boolean; names: string[]; fingerprint: string; error: string } | null
  ha?: SystemHA | null
  checks: SystemCheck[]
}

export interface SystemPoint {
  at: number
  cpu: number
  own_cpu: number
  memory: number
  own_memory: number
  // received and sent, by interface
  network: Record<string, [number, number]>
}

export interface SystemHistory {
  // seconds between two points
  step: number
  memory_total: number
  points: SystemPoint[]
}

export interface LogEntry {
  at: number
  level: 'debug' | 'info' | 'warn' | 'error'
  message: string
  attrs: string
}

export interface Status {
  apply_error: string
  servers: number
  peers: number
  connected: number
  sessions: number
  login_port: number
  version: string
  // the routes to change on the routers: the address of the Docker host changed
  host_changes: HostAddressChange[]
  // what's wrong with Active Directory, null when nothing
  directory: DirectoryAlert | null
  ha_role?: 'active' | 'passive' | string
  ha_peer_url?: string
  ha_split_brain?: boolean
  latest_version?: string
  update_available?: boolean
  release_url?: string
}

// the warning about Active Directory at the top of the pages
export interface DirectoryAlert {
  // the error of the syncs that fail in a row, since then
  error?: string
  failing_since?: number
  // the users a sync didn't disable, waiting for an Administrator
  held?: number
  // when the service account's password expires: soon, or already
  password_expires?: number
}

export interface HostAddressChange {
  server: string
  tunnel: string
  address: string
  // the address the router still has
  previous: string
  at: number
}

export interface PasswordPolicy {
  min_length: number
  require_lower: boolean
  require_upper: boolean
  require_digit: boolean
  require_symbol: boolean
}

export interface Settings {
  public_host: string
  password_policy: PasswordPolicy
  require_admin_mfa: boolean
  // with device binding, the hours a new peer can enroll its device
  enroll_hours: number
  // the days Activity keeps the history
  history_days: number
  // the days an administrator can log in from a remembered browser without a code, 0 when off
  admin_remember_days: number
  // the flow logs, and the days they're kept
  flow_logs: FlowMode
  flow_days: number
  // the domains of the own DNS: only names under them open addresses inside the networks of a server; none, every name
  internal_domains: string[]
}

// admin: everything; operator: the users, the peers and the sessions; viewer: sees, changes nothing
export type Role = 'admin' | 'operator' | 'viewer'
// what an administrator must do before the rest of the web UI
export type SetupStep = '' | 'password' | 'mfa'

export interface Me {
  id: number
  username: string
  full_name: string
  role: Role
  totp: boolean
  setup: SetupStep
  require_admin_mfa: boolean
  password_policy: PasswordPolicy
}

export interface AdminAccount {
  id: number
  username: string
  full_name: string
  role: Role
  totp: boolean
  disabled: boolean
  must_change_password: boolean
  last_login_at: number
  last_login_from: string
  created_at: number
  updated_at: number
  // counts the changes made by the administrators: a form sends the one it opened with, see ApiError data of
  // 'changed'; updated_by made the latest one
  version: number
  updated_by: string
}

export interface AdminDevice {
  id: number
  created_at: number
  expires_at: number
  last_used_at: number
  last_used_from: string
}

export interface AdminInput {
  username: string
  full_name: string
  role: Role
  disabled: boolean
  // only when added: the first password, changed at the first login
  password?: string
  // when edited: the version the form opened with
  version?: number
}

export interface TotpSetup {
  secret: string
  uri: string
}

// an import of users from a CSV file: the user each row adds, or why it can't (by column, the codes of the
// validation)
export interface ImportRow {
  line: number
  username: string
  full_name: string
  // '' for a row skipped
  password: '' | 'given' | 'generated'
  // a user already there, with skip: the row adds and changes nothing
  skipped?: boolean
  errors?: Record<string, string>
}

export interface ImportResult {
  rows: ImportRow[]
  users: number
  skipped: number
  invalid: number
  imported: boolean
  // the passwords made for the users without one in the file: shown this once
  passwords?: { username: string; password: string }[]
}

// Active Directory: the members of a group are synced as users, and their passwords are checked there
export type DirectorySecurity = 'ldaps' | 'starttls'
export type DirectoryUsername = 'sAMAccountName' | 'userPrincipalName'

export interface DirectorySettings {
  enabled: boolean
  // the domain controllers, host or host:port, tried in order
  servers: string[]
  security: DirectorySecurity
  // PEM, for domain controllers whose certificate isn't trusted by the system
  ca_certificates: string
  bind_user: string
  // only sent: empty keeps the password saved
  bind_password?: string
  base_dn: string
  group: string
  username_attribute: DirectoryUsername
  sync_minutes: number
  link_local_users: boolean
}

// a member of the group left out by the sync, and why
export interface DirectorySkip {
  username: string
  reason: 'invalid_username' | 'local_user' | 'other_account' | 'taken'
}

export interface DirectoryStatus {
  // when the latest sync ended, 0 before the first
  at: number
  error: string
  members: number
  added: number
  updated: number
  disabled: number
  skipped: DirectorySkip[]
  // the usernames a sync would have disabled, too many at once: none was, until an Administrator confirms
  held: string[]
  // when the service account's password expires, 0 when it never does or Active Directory doesn't tell
  password_expires: number
  // the domain controllers that didn't answer before the one that did, and why
  unanswered: string[]
  // the syncs that failed in a row, since when
  failures: number
  failing_since: number
}

export interface DirectoryView extends DirectorySettings {
  bind_password_set: boolean
  status: DirectoryStatus
}

// what a test of the settings found
export interface DirectoryTest {
  error: string
  members: number
  disabled: number
  sample: string[]
}

// what a backup has, before a restore
export interface BackupSummary {
  created_at: number
  made_by: string
  servers: number
  peers: number
  users: number
  administrators: number
  // the enabled administrators with the role Administrator: they can log in after the restore
  admin_usernames: string[]
  // the administrator logged in is in the backup: the same username logs in after the restore
  includes_you: boolean
}

export class ApiError extends Error {
  status: number
  code: string
  fields: Record<string, string>
  // what's wrong, in words, when a code isn't enough: the content of a backup
  detail: string
  // the whole answer: for 'changed', current (what it is now), by and at
  data: Record<string, unknown>

  constructor(status: number, code: string, fields: Record<string, string> = {}, detail = '', data: Record<string, unknown> = {}) {
    super(code)
    this.status = status
    this.code = code
    this.fields = fields
    this.detail = detail
    this.data = data
  }
}

let onUnauthorized: () => void = () => {}
let onSetupRequired: (step: SetupStep) => void = () => {}

// the router sends the user back to the login page when the session of the web UI ends
export function setUnauthorizedHandler(handler: () => void) {
  onUnauthorized = handler
}

// and to the setup of the account when the server asks for it first
export function setSetupRequiredHandler(handler: (step: SetupStep) => void) {
  onSetupRequired = handler
}

// The latest input of the administrator on the page. A request sent long after it is a refresh of the page by
// itself, not a sign of someone there: it carries X-Background, and doesn't keep the session from ending when idle.
const idleAfter = 60_000
let lastInput = Date.now()
if (typeof window !== 'undefined') {
  for (const name of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
    window.addEventListener(name, () => (lastInput = Date.now()), { capture: true, passive: true })
  }
}

async function send(method: string, path: string, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = { 'X-Requested-With': 'authway', Accept: 'application/json' }
  if (Date.now() - lastInput > idleAfter) {
    headers['X-Background'] = '1'
  }
  const init: RequestInit = { method, headers, credentials: 'same-origin', cache: 'no-store' }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
    init.body = JSON.stringify(body)
  }
  let response: Response
  try {
    response = await fetch('/api' + path, init)
  } catch {
    throw new ApiError(0, 'unreachable')
  }
  if (!response.ok) {
    let data: { error?: string; fields?: Record<string, string>; setup?: SetupStep; detail?: string } = {}
    try {
      data = await response.json()
    } catch {
      // not JSON: the status says enough
    }
    if (response.status === 401 && path !== '/login') {
      onUnauthorized()
    }
    if (response.status === 403 && data.error === 'setup_required' && data.setup) {
      onSetupRequired(data.setup)
    }
    throw new ApiError(response.status, data.error ?? 'http_' + response.status, data.fields ?? {}, data.detail ?? '', data)
  }
  return response
}

async function json<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await send(method, path, body)
  return (await response.json()) as T
}

export const api = {
  login: (username: string, password: string, otp = '', remember = false) =>
    json<{ username: string; role: Role; setup: SetupStep }>('POST', '/login', { username, password, otp, remember }),
  logout: () => json('POST', '/logout'),
  me: () => json<Me>('GET', '/me'),
  myDevices: () => json<AdminDevice[]>('GET', '/me/devices'),
  forgetMyDevice: (id: number) => json('DELETE', `/me/devices/${id}`),
  startTotp: (password: string) => json<TotpSetup>('POST', '/me/totp', { password }),
  confirmTotp: (code: string) => json('PUT', '/me/totp', { code }),
  removeMyTotp: (password: string) => json('DELETE', '/me/totp', { password }),

  admins: () => json<AdminAccount[]>('GET', '/admins'),
  adminDevices: (id: number) => json<AdminDevice[]>('GET', `/admins/${id}/devices`),
  forgetAdminDevice: (id: number, deviceId: number) => json('DELETE', `/admins/${id}/devices/${deviceId}`),
  createAdmin: (input: AdminInput) => json<AdminAccount>('POST', '/admins', input),
  updateAdmin: (id: number, input: AdminInput) => json<AdminAccount>('PUT', `/admins/${id}`, input),
  deleteAdmin: (id: number) => json('DELETE', `/admins/${id}`),
  resetAdminPassword: (id: number, password: string) => json('PUT', `/admins/${id}/password`, { password }),
  removeAdminTotp: (id: number) => json('DELETE', `/admins/${id}/totp`),
  changePassword: (current: string, password: string) => json('PUT', '/me/password', { current, password }),
  status: () => json<Status>('GET', '/status'),
  // the routers have the routes through the new addresses of the Docker host
  confirmHostAddresses: () => json('POST', '/host-addresses/confirm'),
  system: () => json<SystemSnapshot>('GET', '/system'),
  // the points of the latest seconds, after since only
  systemHistory: (seconds: number, since = 0) =>
    json<SystemHistory>('GET', `/system/history?range=${seconds}${since ? `&since=${since}` : ''}`),
  // the warnings and the errors, or all the latest lines
  systemLog: (all = false) => json<LogEntry[]>('GET', `/system/log${all ? '?level=all' : ''}`),
  ha: () => json<HAStatus>('GET', '/ha'),
  saveHA: (input: HAConfigInput) => json<HAStatus>('PUT', '/ha', input),
  pairHA: (input: HAPairInput) => json<HAStatus>('POST', '/ha/pair', input),
  testHA: (input: HAConfigInput) => json<HATestResult>('POST', '/ha/test', input),
  syncHANow: () => json<HAStatus>('POST', '/ha/sync-now', {}),
  haUpgradeStatus: () => json<ClusterUpgradeStatus>('GET', '/ha/upgrade-status'),
  checkHAUpgrade: () => json<ClusterUpgradeStatus>('POST', '/ha/upgrade-check'),
  startHAUpgrade: (input: HAUpgradeInput) => json<ClusterUpgradeStatus>('POST', '/ha/upgrade-cluster', input),
  settings: () => json<Settings>('GET', '/settings'),
  saveSettings: (settings: Partial<Settings>) => json<Settings>('PUT', '/settings', settings),
  // the file of a backup: the whole configuration, sealed with the passphrase
  async backup(password: string, passphrase: string): Promise<{ name: string; text: string }> {
    const response = await send('POST', '/backup', { password, passphrase })
    const disposition = response.headers.get('Content-Disposition') ?? ''
    const match = /filename="?([^";]+)"?/.exec(disposition)
    return { name: match?.[1] ?? 'authway-backup.json', text: await response.text() }
  },
  // Active Directory; a test uses the values of the form, saved or not, and changes nothing
  directory: () => json<DirectoryView>('GET', '/directory'),
  saveDirectory: (settings: DirectorySettings) => json<DirectoryView>('PUT', '/directory', settings),
  testDirectory: (settings: DirectorySettings) => json<DirectoryTest>('POST', '/directory/test', settings),
  // disable: how many held users an Administrator agreed to disable
  syncDirectory: (disable = 0) => json<DirectoryStatus>('POST', '/directory/sync', disable ? { disable } : {}),
  checkBackup: (passphrase: string, backup: string) => json<BackupSummary>('POST', '/restore/check', { passphrase, backup }),
  restore: (password: string, passphrase: string, backup: string) =>
    json<BackupSummary>('POST', '/restore', { password, passphrase, backup }),

  servers: () => json<Server[]>('GET', '/servers'),
  // for a new server, or with serverId the values that server can take, its IPv6 network
  serverDefaults: (serverId?: number) =>
    json<ServerSuggestion>('GET', serverId ? `/servers/defaults?server=${serverId}` : '/servers/defaults'),
  createServer: (input: ServerInput) => json<Server>('POST', '/servers', input),
  updateServer: (id: number, input: ServerInput) => json<Server>('PUT', `/servers/${id}`, input),
  deleteServer: (id: number) => json('DELETE', `/servers/${id}`),

  peers: (serverId: number) => json<Peer[]>('GET', `/servers/${serverId}/peers`),
  createPeer: (serverId: number, input: PeerInput) => json<Peer>('POST', `/servers/${serverId}/peers`, input),
  updatePeer: (id: number, input: PeerInput) => json<Peer>('PUT', `/peers/${id}`, input),
  deletePeer: (id: number) => json('DELETE', `/peers/${id}`),
  newPeerKeys: (id: number) => json<Peer>('POST', `/peers/${id}/keys`),
  logoutPeer: (id: number) => json('POST', `/peers/${id}/logout`),
  peerAlerts: (id: number) => json<Alert[]>('GET', `/peers/${id}/alerts`),
  clearPeerAlerts: (id: number) => json('DELETE', `/peers/${id}/alerts`),
  // hours 0: the ones of the settings
  allowDevice: (id: number, hours = 0) => json<Peer>('POST', `/peers/${id}/device`, { hours }),
  revokeDevice: (id: number) => json<Peer>('DELETE', `/peers/${id}/device`),
  approveDevice: (id: number, keyId: string) => json<Peer>('POST', `/peers/${id}/device/approve`, { key_id: keyId }),
  rejectDevice: (id: number, keyId: string) => json<Peer>('POST', `/peers/${id}/device/reject`, { key_id: keyId }),
  alerts: (limit = 200) => json<Alert[]>('GET', `/alerts?limit=${limit}`),
  async peerConfig(id: number): Promise<{ name: string; text: string }> {
    const response = await send('GET', `/peers/${id}/config`)
    const disposition = response.headers.get('Content-Disposition') ?? ''
    const match = /filename="?([^";]+)"?/.exec(disposition)
    return { name: match?.[1] ?? 'wireguard.conf', text: await response.text() }
  },

  // users from a CSV file: checked, or imported whole; skip: the users already there are skipped, not refused
  importCheck: (csv: string, skip: boolean) => json<ImportResult>('POST', '/import', { csv, check: true, skip_existing: skip }),
  importFile: (csv: string, skip: boolean) => json<ImportResult>('POST', '/import', { csv, check: false, skip_existing: skip }),

  users: () => json<User[]>('GET', '/users'),
  createUser: (input: UserInput) => json<User>('POST', '/users', input),
  updateUser: (id: number, input: UserInput) => json<User>('PUT', `/users/${id}`, input),
  deleteUser: (id: number) => json('DELETE', `/users/${id}`),
  setupTotp: (id: number) => json<TotpSetup>('POST', `/users/${id}/totp`),
  removeTotp: (id: number) => json('DELETE', `/users/${id}/totp`),
  // a code from the app of the user, while the key waits for its first code
  checkTotp: (id: number, code: string) => json<User>('PUT', `/users/${id}/totp`, { code }),

  sessions: () => json<Session[]>('GET', '/sessions'),
  endSession: (id: number) => json('DELETE', `/sessions/${id}`),
  history: (filter: HistoryFilter = {}) => json<Page<Session>>('GET', '/history' + query(filter)),
  connections: (filter: HistoryFilter = {}) => json<Page<Connection>>('GET', '/connections' + query(filter)),
  events: (filter: HistoryFilter = {}) => json<Page<EventItem>>('GET', '/events' + query(filter)),
  flows: (filter: HistoryFilter = {}) => json<Page<Flow>>('GET', '/flows' + query(filter)),
  flowStatus: () => json<FlowStatus>('GET', '/flows/status'),
  // every row of a list that matches the filter, as a CSV file
  // the file, and how many rows it has of how many match: fewer when it stops at the limit of the server
  async historyCSV(
    list: HistoryList,
    filter: HistoryFilter,
  ): Promise<{ name: string; text: string; rows: number; total: number }> {
    const response = await send('GET', `/${list}/csv` + query({ ...filter, limit: undefined, offset: undefined }))
    const disposition = response.headers.get('Content-Disposition') ?? ''
    const match = /filename="?([^";]+)"?/.exec(disposition)
    const rows = Number(response.headers.get('X-Row-Count') ?? 0)
    const total = Number(response.headers.get('X-Total-Count') ?? rows)
    return { name: match?.[1] ?? `authway-${list}.csv`, text: await response.text(), rows, total }
  },
}
