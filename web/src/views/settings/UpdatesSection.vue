<script setup lang="ts">
import { computed, inject, onBeforeUnmount, onMounted, ref, watch } from 'vue'

import { api, ApiError, type ClusterUpgradeStatus, type HAStatus } from '../../api'
import UiBadge from '../../components/UiBadge.vue'
import UiButton from '../../components/UiButton.vue'
import UiInput from '../../components/UiInput.vue'
import UiNotice from '../../components/UiNotice.vue'
import { dateTime, errorMessage } from '../../format'
import { confirm, notify } from '../../state'

const TRACK_KEY = 'authway.upgrade.trackId'
const card = 'rounded-xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900'

const props = defineProps<{ active: boolean }>()
const refreshStatus = inject<() => void>('refreshStatus', () => {})

const ha = ref<HAStatus | null>(null)
const upgrade = ref<ClusterUpgradeStatus | null>(null)
const loadError = ref('')
const reconnecting = ref(false)
const customTag = ref('')
const showCustomTag = ref(false)
const upgrading = ref(false)
const checkingRelease = ref(false)
const upgradeError = ref('')
const trackedId = ref(typeof window !== 'undefined' ? window.sessionStorage.getItem(TRACK_KEY) || '' : '')

let loadToken = 0
let pollTimer: ReturnType<typeof setTimeout> | undefined
let unmounted = false

function trackUpgrade(id?: string) {
  const val = (id || '').trim()
  if (!val) return
  trackedId.value = val
  if (typeof window !== 'undefined') {
    window.sessionStorage.setItem(TRACK_KEY, val)
  }
}

function dismissTracker() {
  trackedId.value = ''
  reconnecting.value = false
  if (typeof window !== 'undefined') {
    window.sessionStorage.removeItem(TRACK_KEY)
  }
}

function hostFromUrl(raw?: string): string {
  const text = (raw || '').trim()
  if (!text) return ''
  try {
    return new URL(text).hostname
  } catch {
    return text
  }
}

const currentHost = computed(() => {
  const selfHost = hostFromUrl(ha.value?.self_url)
  if (selfHost) return selfHost
  return typeof window !== 'undefined' ? window.location.hostname : 'this node'
})
const peerHost = computed(() => hostFromUrl(ha.value?.peer_url) || 'peer node')

const upgradeInProgress = computed(() => {
  const p = upgrade.value?.phase || 'idle'
  return ['upgrading_passive', 'syncing', 'failing_over', 'upgrading_active', 'upgrading_local'].includes(p)
})

const upgradeTone = computed(() => {
  if (reconnecting.value) return 'amber' as const
  if (!showProgressTracker.value) return 'gray' as const
  const p = upgrade.value?.phase || 'idle'
  if (p === 'completed') return 'green' as const
  if (p === 'failed') return 'red' as const
  if (upgradeInProgress.value) return 'amber' as const
  return 'gray' as const
})

const upgradePhaseLabel = computed(() => {
  if (reconnecting.value) return 'Reconnecting…'
  if (!showProgressTracker.value) {
    return upgrade.value?.release?.update_available ? 'Update available' : 'Up to date'
  }
  switch (upgrade.value?.phase) {
    case 'upgrading_passive': return 'Upgrading Standby…'
    case 'syncing': return 'Syncing before failover…'
    case 'failing_over': return 'Failing over VIP & upgrading Primary…'
    case 'upgrading_active': return 'Upgrading former Primary…'
    case 'upgrading_local': return 'Upgrading server…'
    case 'completed': return 'Completed'
    case 'failed': return 'Failed / Rolled back'
    default: return 'Idle'
  }
})

const upgradeReady = computed(() => {
  const u = upgrade.value
  if (!u || !u.local?.ready) return false
  if (ha.value?.enabled) {
    if (ha.value.role !== 'active' || ha.value.split_brain) return false
    if (u.peer && !u.peer.ready) return false
  }
  return true
})

// Show the big Progress Bar & Result card ONLY when an upgrade is actively running OR was started/watched in this session.
const showProgressTracker = computed(() => {
  if (reconnecting.value || upgradeInProgress.value) return true
  if (!trackedId.value || !upgrade.value?.id) return false
  return upgrade.value.id === trackedId.value
})

const progressPercent = computed(() => {
  const u = upgrade.value
  if (!u) return 0
  if (u.phase === 'completed') return 100
  if (!ha.value?.enabled) {
    switch (u.local?.phase) {
      case 'pulling': return 25
      case 'restarting': return 55
      case 'verifying': return 85
      case 'completed': return 100
      case 'failed':
      case 'rolled_back': return 100
      default: return u.phase === 'upgrading_local' ? 15 : u.phase === 'failed' ? 100 : 0
    }
  }
  switch (u.phase) {
    case 'upgrading_passive': {
      switch (u.peer?.phase) {
        case 'pulling': return 15
        case 'restarting': return 28
        case 'verifying': return 38
        case 'completed': return 45
        default: return 10
      }
    }
    case 'syncing': return 55
    case 'failing_over': return 70
    case 'upgrading_active': {
      const peerPhase = u.peer?.phase || u.local?.phase
      switch (peerPhase) {
        case 'pulling': return 80
        case 'restarting': return 88
        case 'verifying': return 95
        default: return 75
      }
    }
    case 'failed': return 100
    default: return 0
  }
})

type StepState = 'done' | 'active' | 'error' | 'pending'

interface StepItem {
  label: string
  state: StepState
}

const progressSteps = computed<StepItem[]>(() => {
  const u = upgrade.value
  if (!u) return []
  const isCluster = Boolean(ha.value?.enabled)
  const failed = u.phase === 'failed'
  const pct = progressPercent.value

  if (!isCluster) {
    const cur = u.local?.phase || u.phase
    const activeIdx =
      cur === 'completed' ? 4 : cur === 'verifying' ? 2 : cur === 'restarting' ? 1 : cur === 'pulling' || u.phase === 'upgrading_local' ? 0 : 0
    const labels = ['Pull image', 'Recreate container', 'Healthcheck', 'Completed']
    return labels.map((label, idx) => {
      if (u.phase === 'completed') return { label, state: 'done' }
      if (failed) {
        if (idx < activeIdx) return { label, state: 'done' }
        if (idx === activeIdx) return { label, state: 'error' }
        return { label, state: 'pending' }
      }
      if (idx < activeIdx) return { label, state: 'done' }
      if (idx === activeIdx) return { label, state: 'active' }
      return { label, state: 'pending' }
    })
  }

  let activeIdx = 0
  if (u.phase === 'completed') activeIdx = 5
  else if (u.phase === 'upgrading_active') activeIdx = 3
  else if (u.phase === 'failing_over') activeIdx = 2
  else if (u.phase === 'syncing') activeIdx = 1
  else if (u.phase === 'upgrading_passive') activeIdx = 0
  else if (failed) {
    activeIdx = pct >= 70 ? 3 : pct >= 55 ? 2 : pct >= 45 ? 1 : 0
  }

  const labels = ['Upgrade Standby', 'Final HA sync', 'Failover VIP', 'Upgrade Primary', 'Completed']
  return labels.map((label, idx) => {
    if (u.phase === 'completed') return { label, state: 'done' }
    if (failed) {
      if (idx < activeIdx) return { label, state: 'done' }
      if (idx === activeIdx) return { label, state: 'error' }
      return { label, state: 'pending' }
    }
    if (idx < activeIdx) return { label, state: 'done' }
    if (idx === activeIdx) return { label, state: 'active' }
    return { label, state: 'pending' }
  })
})

function elapsedText(started?: number, updated?: number): string {
  if (!started || !updated || updated < started) return ''
  const secs = updated - started
  if (secs < 60) return `${secs}s`
  const mins = Math.floor(secs / 60)
  const rem = secs % 60
  return rem ? `${mins}m ${rem}s` : `${mins}m`
}

function clearPoll() {
  if (pollTimer !== undefined) {
    clearTimeout(pollTimer)
    pollTimer = undefined
  }
}

function scheduleNextPoll() {
  clearPoll()
  if (unmounted || !props.active) return
  const fast = upgrading.value || upgradeInProgress.value || reconnecting.value
  pollTimer = setTimeout(() => {
    if (props.active) load()
  }, fast ? 1500 : 5000)
}

async function load() {
  const token = ++loadToken
  try {
    const [data, upg] = await Promise.all([api.ha(), api.haUpgradeStatus()])
    if (token !== loadToken) return
    const wasReconnecting = reconnecting.value
    const wasRunning = upgradeInProgress.value
    ha.value = data
    upgrade.value = upg
    reconnecting.value = false
    loadError.value = ''
    if (['upgrading_passive', 'syncing', 'failing_over', 'upgrading_active', 'upgrading_local'].includes(upg.phase)) {
      trackUpgrade(upg.id)
    }
    if (wasReconnecting || (wasRunning && (upg.phase === 'completed' || upg.phase === 'failed'))) {
      refreshStatus()
    }
  } catch (err) {
    if (token !== loadToken) return
    if (upgradeInProgress.value || upgrading.value || reconnecting.value) {
      reconnecting.value = true
      loadError.value = ''
    } else {
      loadError.value = errorMessage(err)
    }
  } finally {
    if (token === loadToken) {
      scheduleNextPoll()
    }
  }
}

async function checkLatestRelease() {
  if (checkingRelease.value) return
  checkingRelease.value = true
  try {
    const upg = await api.checkHAUpgrade()
    upgrade.value = upg
    if (upg.release?.error) {
      notify(upg.release.error, 'error')
    } else if (upg.release?.update_available && upg.release.latest_tag) {
      notify(`New version ${upg.release.latest_version} is available.`, 'success')
    } else if (upg.release?.latest_version) {
      notify(`You are on the latest version (${upg.release.current_version || upg.release.latest_version}).`, 'success')
    }
    refreshStatus()
  } catch (err) {
    notify(errorMessage(err), 'error')
  } finally {
    checkingRelease.value = false
  }
}

async function runUpgrade(targetTag: string) {
  if (upgrading.value || upgradeInProgress.value) return
  const tag = targetTag.trim()
  if (!tag) {
    upgradeError.value = 'Enter a version tag (for example 0.5.1 or latest).'
    return
  }
  const repo = upgrade.value?.local?.repo || 'ghcr.io/phatdo1819/authway-server'
  const isCluster = Boolean(ha.value?.enabled)
  const ok = await confirm(
    isCluster ? `Upgrade cluster to ${tag}?` : `Upgrade this server to ${tag}?`,
    isCluster
      ? `Both nodes will update to ${repo}:${tag} via their host systemd updater. Standby upgrades and verifies health first (auto-rolling back on error), then VIP fails over (~2–4s) before Primary upgrades.`
      : `The host updater will pull ${repo}:${tag}, recreate the container, and automatically roll back if healthcheck fails.`,
    'Start upgrade',
  )
  if (!ok) return
  upgrading.value = true
  upgradeError.value = ''
  reconnecting.value = false
  try {
    const res = await api.startHAUpgrade({ tag })
    upgrade.value = res
    trackUpgrade(res.id)
    notify(
      isCluster ? `Rolling upgrade to ${tag} started (Standby first).` : `Server upgrade to ${tag} started.`,
      'success',
    )
    refreshStatus()
    clearPoll()
    pollTimer = setTimeout(() => {
      if (props.active) load()
    }, 1000)
  } catch (err) {
    if (err instanceof ApiError && err.detail) {
      upgradeError.value = err.detail
    } else {
      upgradeError.value = errorMessage(err)
    }
  } finally {
    upgrading.value = false
  }
}

onMounted(() => {
  if (props.active) load()
})
onBeforeUnmount(() => {
  unmounted = true
  clearPoll()
})
watch(
  () => props.active,
  (isOpen) => {
    if (isOpen) {
      load()
    } else {
      clearPoll()
    }
  },
)
</script>

<template>
  <div class="space-y-6">
    <UiNotice v-if="loadError" tone="error">{{ loadError }}</UiNotice>

    <section :class="card">
      <div class="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
        <div>
          <div class="flex flex-wrap items-center gap-2">
            <h2 class="text-base font-semibold">
              {{ ha?.enabled ? 'Cluster software updates' : 'Server software updates' }}
            </h2>
            <UiBadge
              v-if="upgrade"
              :tone="upgradeTone"
              :dot="upgradeInProgress || reconnecting || (showProgressTracker && (upgrade.phase === 'completed' || upgrade.phase === 'failed'))"
            >
              {{ upgradePhaseLabel }}
            </UiBadge>
          </div>
          <p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
            <template v-if="ha?.enabled">
              Checks GitHub Releases and performs zero-downtime rolling upgrades across Standby and Primary.
            </template>
            <template v-else>
              Checks GitHub Releases and upgrades this server cleanly via the host systemd updater with automatic rollback.
            </template>
          </p>
          <p v-if="upgrade?.local.repo" class="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Source: <span class="font-mono">{{ upgrade.local.repo }}</span>
            <template v-if="upgrade.release?.current_version">
              · Running version: <span class="font-mono font-semibold">{{ upgrade.release.current_version }}</span>
            </template>
          </p>
        </div>

        <div v-if="upgrade" class="flex flex-wrap items-center gap-2 text-xs">
          <UiBadge :tone="upgrade.local.ready ? 'green' : 'gray'" dot>
            {{ currentHost }}: {{ upgrade.local.ready ? 'Updater ready' : 'Not installed' }}
          </UiBadge>
          <UiBadge v-if="ha?.enabled" :tone="upgrade.peer?.ready ? 'green' : 'gray'" dot>
            {{ peerHost }}: {{ upgrade.peer ? (upgrade.peer.ready ? 'Updater ready' : 'Not installed') : 'Waiting…' }}
          </UiBadge>
        </div>
      </div>

      <!-- Active / Current Session Upgrade Progress Bar (hidden on normal idle visits) -->
      <div
        v-if="upgrade && showProgressTracker"
        class="mt-5 rounded-xl border p-4"
        :class="
          upgrade.phase === 'completed' && !reconnecting
            ? 'border-emerald-200 bg-emerald-50/60 dark:border-emerald-900/60 dark:bg-emerald-950/20'
            : upgrade.phase === 'failed'
              ? 'border-rose-200 bg-rose-50/60 dark:border-rose-900/60 dark:bg-rose-950/20'
              : 'border-sky-200 bg-sky-50/50 dark:border-sky-900/60 dark:bg-sky-950/20'
        "
      >
        <div class="flex flex-wrap items-center justify-between gap-2 text-sm">
          <div class="font-semibold text-slate-900 dark:text-slate-100">
            <template v-if="reconnecting">
              Reconnecting while container restarts / VIP moves…
            </template>
            <template v-else-if="upgrade.phase === 'completed'">
              Upgrade succeeded{{ upgrade.tag ? ` (${upgrade.tag})` : '' }}
            </template>
            <template v-else-if="upgrade.phase === 'failed'">
              Upgrade failed{{ upgrade.tag ? ` (${upgrade.tag})` : '' }} — previous version kept
            </template>
            <template v-else>
              {{ upgradePhaseLabel }}
              <span v-if="upgrade.tag" class="ml-1 font-mono text-xs opacity-80">({{ upgrade.tag }})</span>
            </template>
          </div>
          <div class="flex items-center gap-3 text-xs font-medium tabular-nums text-slate-600 dark:text-slate-300">
            <span v-if="elapsedText(upgrade.started_at, upgrade.updated_at)">
              Duration: {{ elapsedText(upgrade.started_at, upgrade.updated_at) }}
            </span>
            <span class="font-semibold">{{ progressPercent }}%</span>
            <button
              v-if="!upgradeInProgress && !reconnecting"
              type="button"
              class="rounded px-1.5 py-0.5 text-slate-500 hover:bg-black/5 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-white/10 dark:hover:text-slate-100"
              @click="dismissTracker"
            >
              Dismiss
            </button>
          </div>
        </div>

        <div class="mt-3 h-2.5 w-full overflow-hidden rounded-full bg-slate-200/80 dark:bg-slate-800">
          <div
            class="h-full rounded-full transition-all duration-500 ease-out"
            :class="
              upgrade.phase === 'completed' && !reconnecting
                ? 'bg-emerald-600 dark:bg-emerald-500'
                : upgrade.phase === 'failed'
                  ? 'bg-rose-600 dark:bg-rose-500'
                  : 'bg-sky-600 dark:bg-sky-400 animate-pulse'
            "
            :style="{ width: `${progressPercent}%` }"
          />
        </div>

        <ol class="mt-3 grid gap-2 text-xs" :class="progressSteps.length === 5 ? 'sm:grid-cols-5' : 'sm:grid-cols-4'">
          <li
            v-for="(step, idx) in progressSteps"
            :key="step.label"
            class="flex items-center gap-2 rounded-md px-2 py-1.5"
            :class="
              step.state === 'done'
                ? 'bg-emerald-100/70 text-emerald-900 dark:bg-emerald-900/30 dark:text-emerald-300'
                : step.state === 'active'
                  ? 'bg-sky-100 text-sky-900 font-semibold dark:bg-sky-900/40 dark:text-sky-200'
                  : step.state === 'error'
                    ? 'bg-rose-100 text-rose-900 font-semibold dark:bg-rose-900/40 dark:text-rose-200'
                    : 'text-slate-500 dark:text-slate-400'
            "
          >
            <span class="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-white/80 text-[10px] font-bold dark:bg-slate-900/60">
              {{ step.state === 'done' ? '✓' : step.state === 'error' ? '!' : idx + 1 }}
            </span>
            <span class="truncate">{{ step.label }}</span>
          </li>
        </ol>

        <p v-if="upgrade.error" class="mt-3 text-xs font-medium text-rose-800 dark:text-rose-300">
          {{ upgrade.message ? `${upgrade.message} (${upgrade.error})` : upgrade.error }}
        </p>
        <p v-else-if="upgrade.message" class="mt-3 text-xs text-slate-700 dark:text-slate-300">
          {{ upgrade.message }}
          <template v-if="upgrade.phase === 'completed' && upgrade.local.image">
            · Active image: <span class="font-mono font-semibold">{{ upgrade.local.image }}</span>
          </template>
        </p>

        <!-- Per-node status inside the active tracker -->
        <div
          v-if="(upgrade.local.phase && upgrade.local.phase !== 'idle') || (upgrade.peer?.phase && upgrade.peer.phase !== 'idle')"
          class="mt-3 grid gap-2.5 text-xs sm:grid-cols-2"
        >
          <div class="rounded-lg border border-black/5 bg-white/70 p-2.5 dark:border-white/10 dark:bg-slate-900/50">
            <div class="flex items-center justify-between gap-2">
              <span class="font-semibold text-slate-800 dark:text-slate-200">{{ currentHost }}</span>
              <UiBadge
                :tone="upgrade.local.phase === 'completed' ? 'green' : upgrade.local.phase === 'failed' || upgrade.local.phase === 'rolled_back' ? 'red' : 'amber'"
                dot
              >
                {{ upgrade.local.phase || 'idle' }}
              </UiBadge>
            </div>
            <p v-if="upgrade.local.message" class="mt-1 text-slate-600 dark:text-slate-300">{{ upgrade.local.message }}</p>
          </div>
          <div v-if="ha?.enabled && upgrade.peer" class="rounded-lg border border-black/5 bg-white/70 p-2.5 dark:border-white/10 dark:bg-slate-900/50">
            <div class="flex items-center justify-between gap-2">
              <span class="font-semibold text-slate-800 dark:text-slate-200">{{ peerHost }}</span>
              <UiBadge
                :tone="upgrade.peer.phase === 'completed' ? 'green' : upgrade.peer.phase === 'failed' || upgrade.peer.phase === 'rolled_back' ? 'red' : 'amber'"
                dot
              >
                {{ upgrade.peer.phase || 'idle' }}
              </UiBadge>
            </div>
            <p v-if="upgrade.peer.message" class="mt-1 text-slate-600 dark:text-slate-300">{{ upgrade.peer.message }}</p>
          </div>
        </div>
      </div>

      <!-- Primary GitHub Release Update Flow -->
      <div class="mt-5 space-y-4">
        <UiNotice
          v-if="upgrade?.release?.update_available && upgrade.release.latest_tag"
          tone="info"
          :title="`New release ${upgrade.release.latest_version} available on GitHub`"
        >
          <p>
            Running <span class="font-mono">{{ upgrade.release.current_version || '—' }}</span>
            → Latest GitHub Release <span class="font-mono font-semibold">{{ upgrade.release.latest_version }}</span>
            <template v-if="upgrade.release.release_url">
              ·
              <a
                :href="upgrade.release.release_url"
                target="_blank"
                rel="noopener noreferrer"
                class="font-medium underline underline-offset-2"
              >
                Release notes
              </a>
            </template>
          </p>
          <p v-if="upgrade.release.release_notes" class="mt-1.5 whitespace-pre-line text-xs opacity-90">
            {{ upgrade.release.release_notes }}
          </p>
          <div class="mt-3">
            <UiButton
              type="button"
              variant="primary"
              :disabled="!upgradeReady || upgrading || upgradeInProgress || reconnecting"
              :loading="upgrading || upgradeInProgress || reconnecting"
              @click="runUpgrade(upgrade.release.latest_tag)"
            >
              {{ ha?.enabled ? `Update cluster to ${upgrade.release.latest_version}` : `Update server to ${upgrade.release.latest_version}` }}
            </UiButton>
          </div>
        </UiNotice>

        <div
          v-else-if="upgrade?.release && !upgrade.release.error && upgrade.release.latest_version"
          class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50/70 px-4 py-3 text-sm dark:border-slate-800 dark:bg-slate-800/40"
        >
          <div>
            <p class="font-medium text-slate-900 dark:text-slate-100">
              You’re on the latest version
              <span class="ml-1 font-mono text-xs text-slate-600 dark:text-slate-300">({{ upgrade.release.current_version || upgrade.release.latest_version }})</span>
            </p>
            <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Latest GitHub Release: <span class="font-mono">{{ upgrade.release.latest_version }}</span>
              <template v-if="upgrade.release.checked_at"> · Checked {{ dateTime(upgrade.release.checked_at) }}</template>
            </p>
          </div>
          <UiButton
            type="button"
            variant="secondary"
            size="sm"
            :loading="checkingRelease"
            @click="checkLatestRelease"
          >
            Check for updates
          </UiButton>
        </div>

        <div
          v-else-if="upgrade?.release?.error"
          class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50/70 px-4 py-3 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-800/40 dark:text-slate-300"
        >
          <span>GitHub release check: {{ upgrade.release.error }}</span>
          <UiButton type="button" variant="secondary" size="sm" :loading="checkingRelease" @click="checkLatestRelease">
            Retry check
          </UiButton>
        </div>

        <div v-else class="flex items-center gap-3">
          <UiButton type="button" variant="secondary" :loading="checkingRelease" @click="checkLatestRelease">
            Check for updates
          </UiButton>
        </div>

        <UiNotice v-if="upgradeError" tone="error">{{ upgradeError }}</UiNotice>

        <p v-if="upgrade && (!upgrade.local.ready || (ha?.enabled && upgrade.peer && !upgrade.peer.ready))" class="text-xs text-slate-500 dark:text-slate-400">
          <template v-if="ha?.enabled">
            Run <span class="font-mono">sudo /opt/authway-server/deploy/ha/install-ha.sh</span> on both hosts once to enable 1-click Web UI upgrades.
          </template>
          <template v-else>
            Run <span class="font-mono">sudo /opt/authway-server/deploy/ha/install-ha.sh --updater-only</span> on this host once to enable 1-click Web UI upgrades.
          </template>
        </p>
        <p v-else-if="ha?.enabled && ha.role !== 'active'" class="text-xs text-slate-500 dark:text-slate-400">
          Start rolling upgrades from the Active Primary node (via your Virtual IP).
        </p>
      </div>

      <!-- Quiet 1-line history when idle -->
      <p
        v-if="upgrade && !showProgressTracker && upgrade.local.updated_at && upgrade.local.phase && upgrade.local.phase !== 'idle'"
        class="mt-4 text-xs text-slate-500 dark:text-slate-400"
      >
        Last upgrade: <span class="font-mono">{{ upgrade.local.tag || upgrade.local.image || '—' }}</span>
        ({{ upgrade.local.phase }}) on {{ dateTime(upgrade.local.updated_at) }}.
      </p>

      <!-- Collapsible Advanced / Testing Custom Tag Section -->
      <div v-if="upgrade" class="mt-5 border-t border-slate-100 pt-4 dark:border-slate-800">
        <button
          type="button"
          class="text-xs font-medium text-sky-700 hover:underline dark:text-sky-400"
          @click="showCustomTag = !showCustomTag"
        >
          {{ showCustomTag ? 'Hide custom version tag' : 'Install a specific version tag (advanced / offline testing)…' }}
        </button>

        <div v-if="showCustomTag" class="mt-3 flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-slate-800/40">
          <div class="w-56">
            <UiInput
              v-model="customTag"
              label="Specific version tag"
              placeholder="0.5.1 or latest"
              :disabled="upgrading || upgradeInProgress || reconnecting"
            />
          </div>
          <UiButton
            type="button"
            variant="secondary"
            :disabled="!upgradeReady || upgrading || upgradeInProgress || reconnecting"
            :loading="upgrading || upgradeInProgress || reconnecting"
            @click="runUpgrade(customTag)"
          >
            {{ ha?.enabled ? 'Upgrade cluster to tag' : 'Upgrade server to tag' }}
          </UiButton>
          <p class="w-full text-[11px] text-slate-500 dark:text-slate-400">
            For testing specific releases or pre-tagged offline images instead of the latest GitHub Release.
          </p>
        </div>
      </div>
    </section>
  </div>
</template>
