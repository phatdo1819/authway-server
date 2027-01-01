<script setup lang="ts">
import { computed, inject, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'

import { api, type HAStatus } from '../../api'
import UiBadge from '../../components/UiBadge.vue'
import UiButton from '../../components/UiButton.vue'
import UiNotice from '../../components/UiNotice.vue'
import { ago, dateTime, errorMessage, formatBytes } from '../../format'
import { every } from '../../polling'
import { confirm, isAdmin, notify } from '../../state'

const card = 'rounded-xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900'
const th = 'px-4 py-2.5 font-semibold whitespace-nowrap'

const props = defineProps<{ active: boolean }>()
const router = useRouter()
const refreshStatus = inject<() => void>('refreshStatus', () => {})
const canEdit = computed(isAdmin)

const ha = ref<HAStatus | null>(null)
const loadError = ref('')
const syncing = ref(false)
const promoting = ref(false)
const showSyncScope = ref(false)
let loadToken = 0

function hostFromUrl(raw?: string): string {
  const text = (raw || '').trim()
  if (!text) return ''
  try {
    return new URL(text).hostname
  } catch {
    return text
  }
}

const currentAccessOrigin = computed(() => (typeof window !== 'undefined' ? window.location.origin : ''))
const currentAccessHost = computed(() => (typeof window !== 'undefined' ? window.location.hostname : ''))

const viewingViaVip = computed(() => {
  const vip = ha.value?.vip_host?.trim()
  return Boolean(vip && currentAccessHost.value === vip)
})

const directNodeOrigin = computed(() => {
  const h = currentAccessHost.value.trim()
  if (!h || h === 'localhost' || h === '127.0.0.1' || h === '::1') return ''
  if (viewingViaVip.value) return ''
  return currentAccessOrigin.value
})

const effectiveSelfUrl = computed(() => (ha.value?.self_url || directNodeOrigin.value || '').trim())
const effectiveSelfHost = computed(() => hostFromUrl(effectiveSelfUrl.value))
const effectivePeerHost = computed(() => hostFromUrl(ha.value?.peer_url))

const activeNodeLabel = computed(() => {
  if (!ha.value?.enabled) return ''
  if (ha.value.role === 'active') return effectiveSelfHost.value || 'This node'
  return effectivePeerHost.value || 'Peer node'
})

const standbyNodeLabel = computed(() => {
  if (!ha.value?.enabled) return ''
  if (ha.value.role === 'active') return effectivePeerHost.value || 'Peer node'
  return effectiveSelfHost.value || 'This node'
})

function shortHex(hex?: string, n = 12): string {
  if (!hex) return '—'
  return hex.length > n ? `${hex.slice(0, n)}…` : hex
}

const syncTone = computed(() => {
  if (!ha.value?.enabled) return 'gray' as const
  if (ha.value.split_brain || ha.value.last_sync_error || ha.value.apply_error) return 'red' as const
  return ha.value.in_sync ? ('green' as const) : ('amber' as const)
})

const syncLabel = computed(() => {
  if (!ha.value?.enabled) return 'Off'
  if (ha.value.split_brain) return 'Split-brain'
  if (ha.value.last_sync_error) return 'Sync error'
  if (ha.value.apply_error) return 'Apply error'
  return ha.value.in_sync ? 'In sync' : 'Syncing…'
})

const parityRows = computed(() => {
  const cur = ha.value
  if (!cur) return []
  const local = cur.local_counts
  const peer = cur.peer?.counts
  const hasPeerCounts = Boolean(cur.enabled && cur.role === 'active' && peer)
  const item = (label: string, localVal: number, peerVal?: number) => ({
    label,
    localText: localVal.toLocaleString(),
    peerText: hasPeerCounts && peerVal !== undefined ? peerVal.toLocaleString() : '—',
    match: hasPeerCounts && peerVal !== undefined ? localVal === peerVal : null,
  })
  return [
    item('WireGuard servers', local.servers, peer?.servers),
    item('Users', local.users, peer?.users),
    item('Peers (devices)', local.peers, peer?.peers),
    item('Active VPN sessions', local.sessions, peer?.sessions),
    item('Administrators', local.admins, peer?.admins),
    {
      label: 'Web UI TLS certificate',
      localText: shortHex(cur.cert_fingerprint, 17),
      peerText: hasPeerCounts && cur.peer?.cert_fingerprint ? shortHex(cur.peer.cert_fingerprint, 17) : '—',
      match:
        hasPeerCounts && cur.cert_fingerprint && cur.peer?.cert_fingerprint
          ? cur.cert_fingerprint === cur.peer.cert_fingerprint
          : null,
    },
    {
      label: 'Snapshot hash / seq',
      localText: cur.last_hash ? `#${cur.seq ?? 0} · ${shortHex(cur.last_hash, 12)}` : '—',
      peerText:
        hasPeerCounts && cur.peer?.hash ? `#${cur.peer.seq ?? 0} · ${shortHex(cur.peer.hash, 12)}` : '—',
      match:
        hasPeerCounts && cur.last_hash && cur.peer?.hash ? cur.last_hash === cur.peer.hash : null,
    },
  ]
})

const eventBadge: Record<string, 'green' | 'amber' | 'red' | 'gray'> = {
  sync: 'green',
  role: 'amber',
  config: 'gray',
  error: 'red',
  split_brain: 'red',
}

function badgeForEvent(kind: string): 'green' | 'amber' | 'red' | 'gray' {
  return eventBadge[kind] ?? 'gray'
}

async function load() {
  const token = ++loadToken
  try {
    const data = await api.ha()
    if (token !== loadToken) return
    ha.value = data
    loadError.value = ''
  } catch (err) {
    if (token !== loadToken) return
    loadError.value = errorMessage(err)
  }
}

async function syncNow() {
  if (syncing.value) return
  syncing.value = true
  try {
    const updated = await api.syncHANow()
    loadToken++
    ha.value = updated
    notify(
      updated.last_sync_error ? `Sync error: ${updated.last_sync_error}` : 'Standby node synchronized.',
      updated.last_sync_error ? 'error' : 'success',
    )
    refreshStatus()
  } catch (err) {
    notify(errorMessage(err), 'error')
  } finally {
    syncing.value = false
  }
}

async function promoteToActive() {
  const cur = ha.value
  if (promoting.value || !cur?.enabled) return
  const ok = await confirm(
    'Promote this Standby node to Active?',
    'This switches this node to Manual Primary (Active) so you can manage and push state immediately. Make sure the previous Primary node is offline or switched to Standby first to avoid split-brain.',
    'Promote to Active',
  )
  if (!ok) return
  promoting.value = true
  try {
    const updated = await api.saveHA({
      enabled: true,
      self_url: (cur.self_url || directNodeOrigin.value || '') || undefined,
      peer_url: cur.peer_url || '',
      mode: 'active',
      interval_seconds: cur.interval_seconds || 10,
      tls_fingerprint: cur.tls_fingerprint || undefined,
      vip_host: cur.vip_host || undefined,
      vip_only: cur.vip_host ? Boolean(cur.vip_only) : false,
    })
    loadToken++
    ha.value = updated
    notify('This node is now Active (Primary).', 'success')
    refreshStatus()
  } catch (err) {
    notify(errorMessage(err), 'error')
  } finally {
    promoting.value = false
  }
}

function goSettings() {
  router.push({ name: 'settings', query: { tab: 'ha' } })
}

let stop: (() => void) | undefined
onMounted(() => {
  load()
  stop = every(5000, () => {
    if (props.active) {
      load()
    }
  })
})
onBeforeUnmount(() => stop?.())
watch(
  () => props.active,
  (isOpen) => {
    if (isOpen) load()
  },
)
</script>

<template>
  <div class="mt-6 space-y-5">
    <UiNotice v-if="loadError" tone="error">{{ loadError }}</UiNotice>

    <!-- 1. Cluster Sync Overview & Live Topology -->
    <section :class="[card, 'p-5']">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-wrap items-center gap-2">
          <h2 class="text-base font-semibold">High Availability Sync &amp; Status</h2>
          <UiBadge v-if="ha" :tone="ha.enabled ? (ha.role === 'active' ? 'green' : 'amber') : 'gray'" dot>
            {{ ha.enabled ? (ha.role === 'active' ? `Active: ${activeNodeLabel}` : `Standby: ${standbyNodeLabel}`) : 'Standalone' }}
          </UiBadge>
          <UiBadge v-if="ha?.enabled" :tone="syncTone" dot>{{ syncLabel }}</UiBadge>
          <UiBadge v-if="ha?.enabled && ha.vip_host" :tone="ha.vip_alive ? 'sky' : 'amber'" dot>
            VIP {{ ha.vip_host }} · {{ ha.vip_alive ? 'Online' : 'Unreachable' }}
          </UiBadge>
          <UiBadge v-if="ha?.enabled && viewingViaVip" tone="sky">Viewing via VIP</UiBadge>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <UiButton size="sm" icon="refresh" @click="load">Refresh</UiButton>
          <UiButton
            v-if="canEdit && ha?.enabled && ha.role === 'active'"
            size="sm"
            variant="primary"
            icon="refresh"
            :loading="syncing"
            @click="syncNow"
          >
            Sync now
          </UiButton>
          <UiButton
            v-if="canEdit && ha?.enabled && ha.role !== 'active'"
            size="sm"
            variant="primary"
            :loading="promoting"
            @click="promoteToActive"
          >
            Promote to Active
          </UiButton>
          <UiButton v-if="canEdit" size="sm" variant="secondary" @click="goSettings">
            {{ ha?.enabled ? 'Configure HA in Settings ›' : 'Enable HA in Settings ›' }}
          </UiButton>
        </div>
      </div>

      <!-- Visual 2-Node Topology when HA is enabled -->
      <div v-if="ha?.enabled" class="mt-4 space-y-3">
        <div
          class="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5 text-xs"
          :class="
            ha.vip_host && !ha.vip_alive
              ? 'border-amber-200 bg-amber-50/70 text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200'
              : 'border-sky-200 bg-sky-50/70 text-slate-800 dark:border-sky-900/60 dark:bg-sky-950/30 dark:text-slate-200'
          "
        >
          <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span>
              <strong class="text-emerald-700 dark:text-emerald-400">Active Primary:</strong>
              <span class="ml-1 font-mono font-semibold">{{ activeNodeLabel }}</span>
            </span>
            <span>
              <strong class="text-amber-700 dark:text-amber-400">Standby:</strong>
              <span class="ml-1 font-mono font-semibold">{{ standbyNodeLabel }}</span>
            </span>
            <span v-if="ha.vip_host">
              <strong>Virtual IP:</strong>
              <span class="ml-1 font-mono font-semibold">{{ ha.vip_host }}</span>
              <span class="ml-1 opacity-80">
                ({{ ha.vip_alive ? `attached to ${activeNodeLabel}` : 'detached / unreachable' }})
              </span>
            </span>
          </div>
          <span v-if="ha.vip_host" class="text-[11px] opacity-80">
            {{ ha.vip_only ? 'Node IPs redirect to VIP while online' : 'Direct node logins allowed' }}
          </span>
        </div>

        <div class="grid items-stretch gap-3 md:grid-cols-7">
          <!-- This Node Card -->
          <div
            class="flex flex-col justify-between rounded-lg border p-3.5 md:col-span-3"
            :class="
              ha.role === 'active'
                ? 'border-emerald-200 bg-emerald-50/50 dark:border-emerald-900/60 dark:bg-emerald-950/20'
                : 'border-amber-200 bg-amber-50/50 dark:border-amber-900/60 dark:bg-amber-950/20'
            "
          >
            <div>
              <div class="flex flex-wrap items-center justify-between gap-2">
                <span class="text-xs font-semibold text-slate-700 dark:text-slate-200">
                  This node
                  <span v-if="effectiveSelfHost" class="ml-1 font-mono text-slate-900 dark:text-white">
                    ({{ effectiveSelfHost }})
                  </span>
                </span>
                <div class="flex items-center gap-1.5">
                  <UiBadge v-if="ha.vip_alive && ha.role === 'active'" tone="sky">Serves VIP</UiBadge>
                  <UiBadge :tone="ha.role === 'active' ? 'green' : 'amber'">
                    {{ ha.role === 'active' ? 'Active Primary' : 'Passive Standby' }}
                  </UiBadge>
                </div>
              </div>
              <p v-if="effectiveSelfUrl" class="mt-1 truncate font-mono text-xs text-slate-700 dark:text-slate-200">
                {{ effectiveSelfUrl }}
              </p>
              <p v-else class="mt-1 text-xs text-slate-500 dark:text-slate-400">
                {{ ha.role === 'active' ? 'Handling VPN traffic & Web UI writes' : 'Receiving Warm-Standby snapshots' }}
              </p>
              <div class="mt-2 flex flex-wrap gap-x-3.5 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
                <span><strong>{{ ha.local_counts.servers }}</strong> servers</span>
                <span><strong>{{ ha.local_counts.users }}</strong> users</span>
                <span><strong>{{ ha.local_counts.peers }}</strong> peers</span>
                <span><strong>{{ ha.local_counts.sessions }}</strong> sessions</span>
              </div>
            </div>
            <p class="mt-2 border-t border-slate-200/70 pt-2 text-[11px] text-slate-500 dark:border-slate-700/60 dark:text-slate-400">
              Mode: <strong>{{ ha.mode }}</strong> · Interval: <strong>{{ ha.interval_seconds }}s</strong>
              · TLS pin: <strong>{{ ha.tls_fingerprint ? 'Locked' : 'Off' }}</strong>
            </p>
          </div>

          <!-- Replication Arrow -->
          <div class="flex flex-col items-center justify-center py-1 text-center md:col-span-1">
            <div
              class="rounded-full px-2.5 py-1 text-xs font-semibold whitespace-nowrap"
              :class="
                syncTone === 'green'
                  ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-300'
                  : syncTone === 'red'
                    ? 'bg-rose-100 text-rose-800 dark:bg-rose-900/50 dark:text-rose-300'
                    : 'bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-300'
              "
            >
              {{ ha.role === 'active' ? 'Push →' : '← Pull' }}
            </div>
            <span class="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
              {{ ha.last_sync_at ? ago(ha.last_sync_at) : 'Waiting…' }}
            </span>
            <span v-if="ha.seq || ha.bundle_bytes" class="text-[11px] text-slate-400 tabular-nums">
              <template v-if="ha.seq">#{{ ha.seq }}</template>
              <template v-if="ha.seq && ha.bundle_bytes"> · </template>
              <template v-if="ha.bundle_bytes">{{ formatBytes(ha.bundle_bytes) }}</template>
            </span>
          </div>

          <!-- Peer Node Card -->
          <div class="flex flex-col justify-between rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 md:col-span-3 dark:border-slate-800 dark:bg-slate-800/40">
            <div>
              <div class="flex flex-wrap items-center justify-between gap-2">
                <span class="text-xs font-semibold text-slate-700 dark:text-slate-200">
                  Peer node
                  <span v-if="effectivePeerHost" class="ml-1 font-mono text-slate-900 dark:text-white">
                    ({{ effectivePeerHost }})
                  </span>
                </span>
                <UiBadge
                  :tone="
                    ha.split_brain
                      ? 'red'
                      : ha.peer?.reachable
                        ? ha.peer.healthy
                          ? 'green'
                          : 'amber'
                        : ha.role === 'passive'
                          ? 'gray'
                          : 'red'
                  "
                >
                  <template v-if="ha.split_brain">Split-brain</template>
                  <template v-else-if="ha.peer?.reachable">
                    {{ ha.peer.role === 'active' ? 'Active Primary' : 'Standby' }} · {{ ha.peer.healthy ? 'Healthy' : 'Unhealthy' }}
                  </template>
                  <template v-else-if="ha.role === 'passive'">Primary pushes</template>
                  <template v-else>Unreachable</template>
                </UiBadge>
              </div>
              <p class="mt-1 truncate font-mono text-xs text-slate-700 dark:text-slate-200">{{ ha.peer_url }}</p>
              <div v-if="ha.peer?.counts" class="mt-2 flex flex-wrap gap-x-3.5 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
                <span><strong>{{ ha.peer.counts.servers }}</strong> servers</span>
                <span><strong>{{ ha.peer.counts.users }}</strong> users</span>
                <span><strong>{{ ha.peer.counts.peers }}</strong> peers</span>
                <span><strong>{{ ha.peer.counts.sessions }}</strong> sessions</span>
              </div>
              <p v-else class="mt-2 text-xs text-slate-500 dark:text-slate-400">
                <template v-if="ha.role === 'passive'">Active node pushes snapshots every {{ ha.interval_seconds }}s.</template>
                <template v-else>Waiting for peer response…</template>
              </p>
            </div>
            <p class="mt-2 border-t border-slate-200/70 pt-2 text-[11px] text-slate-500 dark:border-slate-700/60 dark:text-slate-400">
              DB secrets: <strong>{{ ha.secrets_encrypted ? 'Encrypted' : 'Unencrypted' }}</strong>
              <template v-if="ha.cert_fingerprint"> · TLS {{ shortHex(ha.cert_fingerprint, 11) }}</template>
            </p>
          </div>
        </div>
      </div>

      <!-- Standalone Summary when HA is not enabled -->
      <div
        v-else
        class="mt-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50/70 px-4 py-3 text-sm dark:border-slate-800 dark:bg-slate-800/40"
      >
        <div>
          <p class="font-medium text-slate-800 dark:text-slate-200">
            High Availability Failover is not enabled
            <span v-if="effectiveSelfHost" class="font-mono text-xs text-slate-500">({{ effectiveSelfHost }})</span>
          </p>
          <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Set up Active-Passive Warm-Standby replication from <strong>Settings › High Availability</strong>. Sync telemetry and failover logs appear here once enabled.
          </p>
        </div>
        <UiBadge :tone="ha?.secrets_encrypted ? 'green' : 'gray'">
          {{ ha?.secrets_encrypted ? 'DB encrypted' : 'DB unencrypted' }}
        </UiBadge>
      </div>

      <UiNotice v-if="ha?.split_brain" tone="error" title="Split-brain detected" class="mt-4">
        Both servers report the Active role. Stop keepalived / switch one node to Standby, or update HA mode in Settings immediately.
      </UiNotice>
      <UiNotice v-else-if="ha?.last_sync_error" tone="error" title="Replication error" class="mt-4">
        {{ ha.last_sync_error }}
      </UiNotice>
      <UiNotice v-if="ha?.apply_error" tone="error" title="Standby apply error" class="mt-4">
        {{ ha.apply_error }}
      </UiNotice>
      <UiNotice
        v-if="ha?.enabled && ha.mode === 'auto' && !ha.vip_alive"
        tone="warning"
        title="Virtual IP / keepalived not detected yet"
        class="mt-4"
      >
        Automatic failover keeps nodes in Standby until <span class="font-mono">keepalived</span> is running on both Linux hosts.
        Open <strong>Configure HA in Settings ›</strong> to copy the host <span class="font-mono">keepalived</span> install commands.
      </UiNotice>
    </section>

    <!-- 2. Resource Parity Table (when enabled or standalone local summary) -->
    <section v-if="ha?.enabled" :class="[card, 'overflow-hidden']">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
        <div>
          <h3 class="font-semibold">Resource parity</h3>
          <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Live comparison between Active ({{ activeNodeLabel || 'Primary' }}) and Standby ({{ standbyNodeLabel || 'Peer' }}).
          </p>
        </div>
        <button
          type="button"
          class="text-xs font-medium text-sky-600 hover:underline dark:text-sky-400"
          @click="showSyncScope = !showSyncScope"
        >
          {{ showSyncScope ? 'Hide sync scope' : 'What gets synced?' }}
        </button>
      </div>

      <div
        v-if="showSyncScope"
        class="grid gap-4 border-b border-slate-200 bg-slate-50/70 px-5 py-3.5 text-xs md:grid-cols-2 dark:border-slate-800 dark:bg-slate-800/40"
      >
        <div>
          <p class="font-semibold text-emerald-700 dark:text-emerald-400">Synced automatically</p>
          <p class="mt-1 text-slate-600 dark:text-slate-300">
            WireGuard servers &amp; keys, users, TOTP secrets, peers, active VPN sessions, access rules, internal DNS domains, AD settings, admins, audit/flow logs, and Web UI TLS cert/key.
          </p>
        </div>
        <div>
          <p class="font-semibold text-slate-800 dark:text-slate-200">Kept per host</p>
          <p class="mt-1 text-slate-600 dark:text-slate-300">
            This node &amp; Peer URLs (<span class="font-mono">data/ha-config.json</span>), role file (<span class="font-mono">data/ha-role</span>), master <span class="font-mono">secrets-key</span> (must match on both hosts), and host keepalived VIP.
          </p>
        </div>
      </div>

      <div class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="bg-slate-50 text-xs text-slate-600 uppercase dark:bg-slate-800/60 dark:text-slate-400">
            <tr>
              <th :class="th">Item</th>
              <th :class="th">This node ({{ effectiveSelfHost || ha.role || '—' }})</th>
              <th :class="th">{{ ha.role === 'active' ? 'Peer standby' : 'Peer active' }} ({{ effectivePeerHost || '—' }})</th>
              <th :class="th">Status</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100 dark:divide-slate-800">
            <tr v-for="row in parityRows" :key="row.label">
              <td class="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">{{ row.label }}</td>
              <td class="px-4 py-2.5 font-mono text-xs tabular-nums">{{ row.localText }}</td>
              <td class="px-4 py-2.5 font-mono text-xs tabular-nums">{{ row.peerText }}</td>
              <td class="px-4 py-2.5">
                <UiBadge v-if="row.match === true" tone="green" dot>Match</UiBadge>
                <UiBadge v-else-if="row.match === false" tone="amber" dot>Syncing</UiBadge>
                <span v-else class="text-xs text-slate-400">—</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- 3. Recent HA Events & Logs -->
    <section v-if="ha?.enabled || ha?.events?.length" :class="[card, 'overflow-hidden']">
      <div class="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
        <h3 class="font-semibold">Recent HA events &amp; sync logs</h3>
      </div>
      <ol v-if="ha?.events?.length" class="divide-y divide-slate-100 dark:divide-slate-800">
        <li v-for="(ev, idx) in ha.events" :key="`${ev.at}-${idx}`" class="flex flex-wrap items-center gap-3 px-5 py-2.5 text-sm">
          <UiBadge :tone="badgeForEvent(ev.kind)">{{ ev.kind.replace('_', ' ') }}</UiBadge>
          <span class="text-xs text-slate-500 tabular-nums dark:text-slate-400">{{ dateTime(ev.at) }}</span>
          <span class="min-w-0 flex-1 break-words text-slate-800 dark:text-slate-200">{{ ev.message }}</span>
        </li>
      </ol>
      <p v-else class="px-5 py-4 text-sm text-slate-500 dark:text-slate-400">
        No HA events recorded yet.
      </p>
    </section>
  </div>
</template>
