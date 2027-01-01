<script setup lang="ts">
import { computed, inject, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { onBeforeRouteLeave, useRouter } from 'vue-router'

import { api, ApiError, type HAConfigInput, type HAPairInput, type HAStatus, type HATestResult } from '../../api'
import UiBadge from '../../components/UiBadge.vue'
import UiButton from '../../components/UiButton.vue'
import UiInput from '../../components/UiInput.vue'
import UiNotice from '../../components/UiNotice.vue'
import UiToggle from '../../components/UiToggle.vue'
import { errorMessage, fieldMessage } from '../../format'
import { every } from '../../polling'
import { confirm, notify, session } from '../../state'

const card = 'rounded-xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900'

const props = defineProps<{ active: boolean }>()
const router = useRouter()
const refreshStatus = inject<() => void>('refreshStatus', () => {})

const ha = ref<HAStatus | null>(null)
const loadError = ref('')
const testing = ref(false)
const saving = ref(false)
const disabling = ref(false)
const testResult = ref<HATestResult | null>(null)
const formError = ref('')
const fieldErrors = ref<Record<string, string>>({})
const disabledRedirectTarget = ref('')
const peerWarning = ref('')

// Wizard state when HA is currently off
const wizardOpen = ref(false)
const wizardStep = ref<1 | 2 | 3 | 4>(1)
const showKeepalivedSnippet = ref(false)
const showUnicast = ref(false)

// HA configuration fields
const dirty = ref(false)
const selfUrl = ref('')
const peerUrl = ref('')
const secret = ref('')
const mode = ref<'auto' | 'active' | 'passive'>('auto')
const intervalSeconds = ref<string | number>(10)
const tlsFingerprint = ref('')
const vipHost = ref('')
const vipOnly = ref(true)
const generatedSecret = ref('')

// Optional 1-click remote peer provisioning
const pairPeerRemote = ref(false)
const peerUsername = ref('')
const peerPassword = ref('')
const peerCode = ref('')
const needPeerOtp = ref(false)
const userToggledPairRemote = ref(false)

// Host keepalived command generator state
const vipCidr = ref('')
const vipInterface = ref('eth0')
const routerId = ref('51')
const primaryPriority = ref('150')
const standbyPriority = ref('100')
const vrrpPass = ref('')
const unicastPrimaryIp = ref('')
const unicastStandbyIp = ref('')
const vipCidrEdited = ref(false)
let unicastEdited = false
let lastAutoVipHost = ''
let loadToken = 0
let redirectTimer: ReturnType<typeof setTimeout> | undefined

function randomVrrpPass(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
  const limit = 256 - (256 % alphabet.length)
  let out = ''
  const buf = new Uint8Array(16)
  while (out.length < 8) {
    crypto.getRandomValues(buf)
    for (const b of buf) {
      if (b < limit) {
        out += alphabet[b % alphabet.length]
        if (out.length === 8) break
      }
    }
  }
  return out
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

const effectiveSelfHost = computed(() => hostFromUrl(ha.value?.self_url || selfUrl.value || directNodeOrigin.value))
const effectivePeerHost = computed(() => hostFromUrl(ha.value?.peer_url || peerUrl.value))

const activeNodeLabel = computed(() => {
  if (!ha.value?.enabled) return ''
  return ha.value.role === 'active'
    ? effectiveSelfHost.value || 'This node'
    : effectivePeerHost.value || 'Peer node'
})

const standbyNodeLabel = computed(() => {
  if (!ha.value?.enabled) return ''
  return ha.value.role === 'active'
    ? effectivePeerHost.value || 'Peer node'
    : effectiveSelfHost.value || 'This node'
})

const peerUrlHostname = computed(() => hostFromUrl(peerUrl.value))

const peerUrlSelfWarning = computed(() => {
  const host = peerUrlHostname.value.toLowerCase()
  if (!host) return ''
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') {
    return 'Loopback points inside this container. Enter the OTHER server’s LAN IP.'
  }
  const cleanVip = vipHost.value.trim().split('/')[0].toLowerCase()
  if (cleanVip && host === cleanVip) {
    return 'Do not enter the Virtual IP as Peer URL. Use the OTHER server’s physical LAN IP.'
  }
  const selfHost = hostFromUrl(selfUrl.value || directNodeOrigin.value).toLowerCase()
  if (selfHost && host === selfHost) {
    return `Peer URL (${host}) matches THIS server. Enter the OTHER server’s IP instead.`
  }
  return ''
})

const roleCards: {
  value: 'auto' | 'active' | 'passive'
  title: string
  tag: string
  thisPreview: string
  peerPreview: string
  subtitle: string
}[] = [
  {
    value: 'auto',
    title: 'Automatic (VIP / keepalived)',
    tag: 'Recommended',
    thisPreview: 'Auto (Active when holding VIP)',
    peerPreview: 'Auto (Standby until failover)',
    subtitle: 'Both nodes run Auto and switch roles automatically within ~2–4s when keepalived moves the Virtual IP.',
  },
  {
    value: 'active',
    title: 'Active (Primary)',
    tag: 'Manual / No VIP',
    thisPreview: 'Always Active (Pushes state)',
    peerPreview: 'Passive Standby (Receives state)',
    subtitle: 'This server leads the cluster and replicates changes to the peer node without keepalived.',
  },
  {
    value: 'passive',
    title: 'Passive (Standby)',
    tag: 'Manual / No VIP',
    thisPreview: 'Always Passive (Read-only mirror)',
    peerPreview: 'Active Primary (Pushes state)',
    subtitle: 'This server runs as warm-standby receiving snapshots from an Active peer node.',
  },
]

const selectedRoleCard = computed(() => roleCards.find((r) => r.value === mode.value) ?? roleCards[0])

const wizardSteps: { step: 1 | 2 | 3 | 4; label: string }[] = [
  { step: 1, label: 'Role & Mode' },
  { step: 2, label: 'Nodes & Secret' },
  { step: 3, label: 'VIP & Security' },
  { step: 4, label: 'Review & Enable' },
]

function syncKeepalivedDefaults(status?: HAStatus | null) {
  if (!vrrpPass.value) {
    vrrpPass.value = randomVrrpPass()
  }
  const activeVipHost = (status?.vip_host || vipHost.value || '').trim()
  if (!vipCidrEdited.value && activeVipHost && activeVipHost !== lastAutoVipHost) {
    lastAutoVipHost = activeVipHost
    vipCidr.value = `${activeVipHost}/24`
  }
  if (!unicastEdited) {
    const localIp = hostFromUrl(status?.self_url || selfUrl.value || directNodeOrigin.value)
    const remoteIp = peerUrlHostname.value
    const isStandby = status?.enabled && status.role !== 'active' && mode.value !== 'active'
    if (isStandby) {
      if (remoteIp) unicastPrimaryIp.value = remoteIp
      if (localIp) unicastStandbyIp.value = localIp
    } else {
      if (localIp) unicastPrimaryIp.value = localIp
      if (remoteIp) unicastStandbyIp.value = remoteIp
    }
  }
}

watch(
  () => [selfUrl.value, peerUrl.value, vipHost.value],
  () => syncKeepalivedDefaults(ha.value),
)

function hydrateForm(status: HAStatus) {
  if (dirty.value || wizardOpen.value) return
  selfUrl.value = status.self_url || directNodeOrigin.value || ''
  peerUrl.value = status.peer_url
  mode.value = (status.mode as 'auto' | 'active' | 'passive') || 'auto'
  intervalSeconds.value = status.interval_seconds || 10
  tlsFingerprint.value = status.tls_fingerprint || ''
  vipHost.value = status.vip_host || ''
  vipOnly.value = status.enabled ? Boolean(status.vip_only) : Boolean(status.vip_host ? status.vip_only : true)
  if (!peerUsername.value) {
    peerUsername.value = session.me?.username || 'admin'
  }
  if (!userToggledPairRemote.value) {
    pairPeerRemote.value = !status.enabled && !status.has_secret
  }
  secret.value = ''
  syncKeepalivedDefaults(status)
}

async function load() {
  const token = ++loadToken
  try {
    const data = await api.ha()
    if (token !== loadToken) return
    ha.value = data
    if (data.in_sync || !data.enabled) {
      peerWarning.value = ''
    }
    hydrateForm(data)
    loadError.value = ''
  } catch (err) {
    if (token !== loadToken) return
    loadError.value = errorMessage(err)
  }
}

let stop: (() => void) | undefined
onMounted(() => {
  syncKeepalivedDefaults(null)
  load()
  stop = every(5000, () => {
    if (props.active) {
      load()
    }
  })
})
onBeforeUnmount(() => {
  stop?.()
  if (redirectTimer !== undefined) {
    clearTimeout(redirectTimer)
    redirectTimer = undefined
  }
})
onBeforeRouteLeave(async () => {
  if (!dirty.value || saving.value || disabling.value) return true
  return confirm('Discard unsaved HA changes?', 'You have unsaved High Availability configuration changes. Leave without saving?', 'Discard changes')
})
watch(
  () => props.active,
  (isOpen) => {
    if (isOpen) {
      load()
    }
  },
)

function startWizard() {
  formError.value = ''
  fieldErrors.value = {}
  testResult.value = null
  disabledRedirectTarget.value = ''
  peerWarning.value = ''
  wizardStep.value = 1
  if (ha.value) {
    // Seed wizard with any previously saved values or smart defaults.
    dirty.value = false
    hydrateForm(ha.value)
  }
  wizardOpen.value = true
}

function cancelWizard() {
  wizardOpen.value = false
  wizardStep.value = 1
  dirty.value = false
  formError.value = ''
  fieldErrors.value = {}
  testResult.value = null
  generatedSecret.value = ''
  peerWarning.value = ''
  peerPassword.value = ''
  peerCode.value = ''
  needPeerOtp.value = false
  userToggledPairRemote.value = false
  if (ha.value) hydrateForm(ha.value)
}

function validateWizardStep(step: 1 | 2 | 3 | 4): boolean {
  formError.value = ''
  fieldErrors.value = {}
  if (step === 2) {
    if (!peerUrl.value.trim()) {
      fieldErrors.value = { peer_url: 'required' }
      return false
    }
    if (!secret.value.trim() && !ha.value?.has_secret) {
      fieldErrors.value = { secret: 'invalid' }
      formError.value = 'Generate or enter a shared HA secret (at least 16 characters).'
      return false
    }
    if (pairPeerRemote.value && !selfUrl.value.trim()) {
      fieldErrors.value = { self_url: 'required' }
      formError.value = 'Enter This node URL so the peer node can connect back.'
      return false
    }
    if (pairPeerRemote.value && !peerPassword.value) {
      fieldErrors.value = { peer_password: 'required' }
      formError.value = 'Enter the peer administrator password to configure both nodes automatically.'
      return false
    }
  } else if (step === 3) {
    const iv = String(intervalSeconds.value).trim() === '' ? 10 : Number(intervalSeconds.value)
    if (!Number.isFinite(iv) || iv < 2 || iv > 3600) {
      fieldErrors.value = { interval_seconds: 'invalid' }
      formError.value = 'Sync interval must be between 2 and 3600 seconds.'
      return false
    }
    if (vipOnly.value && !vipHost.value.trim()) {
      fieldErrors.value = { vip_host: 'required' }
      formError.value = 'Enter the cluster Virtual IP before requiring VIP-only login.'
      return false
    }
  }
  return true
}

function nextWizardStep() {
  if (!validateWizardStep(wizardStep.value)) return
  if (wizardStep.value < 4) {
    wizardStep.value = (wizardStep.value + 1) as 1 | 2 | 3 | 4
  }
}

function goToWizardStep(target: 1 | 2 | 3 | 4) {
  if (target <= wizardStep.value) {
    wizardStep.value = target
    return
  }
  for (let s = wizardStep.value; s < target; s++) {
    if (!validateWizardStep(s as 1 | 2 | 3 | 4)) {
      wizardStep.value = s as 1 | 2 | 3 | 4
      return
    }
  }
  wizardStep.value = target
}

function onWizardSubmit() {
  if (wizardStep.value < 4) {
    nextWizardStep()
    return
  }
  saveConfig()
}

function buildInput(overrides?: Partial<HAConfigInput>): HAConfigInput {
  const effectiveVipHost = vipHost.value.trim()
  return {
    enabled: true,
    self_url: (selfUrl.value.trim() || directNodeOrigin.value || '') || undefined,
    peer_url: peerUrl.value.trim(),
    secret: secret.value.trim() || undefined,
    mode: mode.value,
    interval_seconds: String(intervalSeconds.value).trim() === '' ? 10 : Number(intervalSeconds.value),
    tls_fingerprint: tlsFingerprint.value.trim() || undefined,
    vip_host: effectiveVipHost || undefined,
    vip_only: effectiveVipHost ? vipOnly.value : false,
    ...overrides,
  }
}

function generateSecret() {
  const bytes = new Uint8Array(24)
  crypto.getRandomValues(bytes)
  const value = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  secret.value = value
  generatedSecret.value = value
  if (fieldErrors.value.secret) {
    const next = { ...fieldErrors.value }
    delete next.secret
    fieldErrors.value = next
  }
  formError.value = ''
  dirty.value = true
}

function generateVrrpPass() {
  vrrpPass.value = randomVrrpPass()
}

function swapUnicastIps() {
  const a = unicastPrimaryIp.value
  unicastPrimaryIp.value = unicastStandbyIp.value
  unicastStandbyIp.value = a
  unicastEdited = true
}

const canPinPeerCert = computed(() => {
  const peerFp = testResult.value?.peer?.cert_fingerprint
  if (!ha.value?.enabled || !ha.value.in_sync || !peerFp || peerFp === tlsFingerprint.value) return false
  if (ha.value.cert_fingerprint && peerFp !== ha.value.cert_fingerprint) return false
  return true
})

const autoModeNeedsKeepalived = computed(() => Boolean(ha.value?.enabled && ha.value.mode === 'auto' && !ha.value.vip_alive))

function pinTestedCert() {
  if (!canPinPeerCert.value) return
  const fp = testResult.value?.peer?.cert_fingerprint
  if (!fp) return
  tlsFingerprint.value = fp
  dirty.value = true
  notify('Peer TLS fingerprint filled in. Save settings to lock it.', 'success')
}

async function copyText(text: string, label: string) {
  try {
    await navigator.clipboard.writeText(text)
    notify(`${label} copied.`, 'success')
  } catch {
    notify("Couldn't copy to clipboard.", 'error')
  }
}

async function runTest() {
  if (testing.value || saving.value || disabling.value) return
  testing.value = true
  testResult.value = null
  formError.value = ''
  fieldErrors.value = {}
  try {
    testResult.value = await api.testHA(buildInput())
  } catch (err) {
    if (err instanceof ApiError && Object.keys(err.fields).length) {
      fieldErrors.value = err.fields
      if (err.detail) formError.value = err.detail
    } else {
      formError.value = errorMessage(err)
    }
  } finally {
    testing.value = false
  }
}

function routeErrorStep(fields: Record<string, string>) {
  if (!wizardOpen.value) return
  if (fields.mode) wizardStep.value = 1
  else if (fields.self_url || fields.peer_url || fields.secret || fields.peer_username || fields.peer_password || fields.peer_code) {
    wizardStep.value = 2
  } else if (fields.vip_host || fields.interval_seconds || fields.tls_fingerprint) {
    wizardStep.value = 3
  }
}

function goSyncLogs() {
  router.push({ name: 'system', query: { tab: 'ha' } })
}

async function saveConfig() {
  if (saving.value || disabling.value || testing.value) return
  formError.value = ''
  fieldErrors.value = {}
  saving.value = true
  const didPair = Boolean(pairPeerRemote.value && !ha.value?.enabled)
  try {
    let updated: HAStatus
    if (didPair) {
      const payload: HAPairInput = {
        ...buildInput({ enabled: true }),
        peer_username: peerUsername.value.trim() || undefined,
        peer_password: peerPassword.value,
        peer_code: peerCode.value.trim() || undefined,
      }
      updated = await api.pairHA(payload)
      peerPassword.value = ''
      peerCode.value = ''
      needPeerOtp.value = false
    } else {
      updated = await api.saveHA(buildInput({ enabled: true }))
    }
    loadToken++
    ha.value = updated
    dirty.value = false
    wizardOpen.value = false
    wizardStep.value = 1
    generatedSecret.value = ''
    disabledRedirectTarget.value = ''
    peerWarning.value = updated.peer_warning || ''
    if (updated.mode === 'auto' && !updated.vip_alive) {
      showKeepalivedSnippet.value = true
    }
    hydrateForm(updated)
    testResult.value = null
    notify(
      didPair
        ? 'Both nodes paired and HA Failover enabled.'
        : 'HA Failover settings saved.',
      'success',
    )
    refreshStatus()
  } catch (err) {
    if (err instanceof ApiError && Object.keys(err.fields).length) {
      fieldErrors.value = err.fields
      if (err.fields.peer_code === 'otp_required' || err.fields.peer_code === 'invalid') {
        needPeerOtp.value = true
      }
      routeErrorStep(err.fields)
      if (err.detail) formError.value = err.detail
    } else {
      formError.value = errorMessage(err)
    }
  } finally {
    saving.value = false
  }
}

function safeDirectSettingsUrl(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return ''
  try {
    const parsed = new URL(trimmed)
    if ((parsed.protocol === 'https:' || parsed.protocol === 'http:') && !parsed.username && !parsed.password) {
      return `${parsed.origin}/settings?tab=ha`
    }
  } catch {
    // Ignore malformed direct URL.
  }
  return ''
}

async function disableClusterHA() {
  if (disabling.value || saving.value || testing.value || !ha.value?.enabled) return
  if (
    !(await confirm(
      'Disable HA Failover?',
      'Both nodes will return to standalone mode, stop VIP-only redirects, and keepalived will detach the Virtual IP within ~2–4 seconds so each node is accessible directly.',
      'Disable HA',
    ))
  ) {
    return
  }
  const directTarget = safeDirectSettingsUrl(ha.value.self_url || selfUrl.value || '')
  const wasOnVip = viewingViaVip.value
  disabling.value = true
  formError.value = ''
  try {
    const updated = await api.saveHA(buildInput({ enabled: false }))
    loadToken++
    ha.value = updated
    dirty.value = false
    wizardOpen.value = false
    wizardStep.value = 1
    generatedSecret.value = ''
    userToggledPairRemote.value = false
    peerWarning.value = updated.peer_warning || ''
    testResult.value = null
    hydrateForm(updated)
    refreshStatus()

    if (wasOnVip && directTarget) {
      disabledRedirectTarget.value = directTarget
      notify(`HA disabled. Virtual IP detaching — redirecting to ${new URL(directTarget).origin}…`, 'success')
      if (redirectTimer !== undefined) clearTimeout(redirectTimer)
      redirectTimer = setTimeout(
        () => {
          redirectTimer = undefined
          window.location.replace(directTarget)
        },
        updated.peer_warning ? 3500 : 2200,
      )
    } else {
      notify('HA Failover disabled; Virtual IP detaches within ~2–4 seconds.', 'success')
    }
  } catch (err) {
    formError.value = errorMessage(err)
  } finally {
    disabling.value = false
  }
}

async function forgetSavedSecret() {
  if (disabling.value || saving.value || testing.value || !ha.value || ha.value.enabled || !ha.value.has_secret) return
  if (
    !(await confirm(
      'Forget saved HA secret?',
      'This clears the dormant shared secret from this node so a peer can no longer re-enable HA remotely until you pair again.',
      'Forget secret',
    ))
  ) {
    return
  }
  disabling.value = true
  formError.value = ''
  try {
    const updated = await api.saveHA(buildInput({ enabled: false, clear_secret: true, secret: undefined }))
    loadToken++
    ha.value = updated
    userToggledPairRemote.value = false
    peerWarning.value = ''
    hydrateForm(updated)
    notify('Saved HA secret cleared from this node.', 'success')
  } catch (err) {
    formError.value = errorMessage(err)
  } finally {
    disabling.value = false
  }
}

function discardChanges() {
  dirty.value = false
  generatedSecret.value = ''
  fieldErrors.value = {}
  formError.value = ''
  if (ha.value) hydrateForm(ha.value)
}

const oneLine = (v: string) => v.replace(/[\r\n]+/g, '').trim()
const shQuote = (v: string) => `'${oneLine(v).replace(/'/g, `'\\''`)}'`

function keepalivedEnvSnippet(priority: string, localIp: string, peerIp: string) {
  const lines = [
    `HA_VIP=${shQuote(vipCidr.value || '192.168.100.250/24')}`,
    `HA_INTERFACE=${shQuote(vipInterface.value)}`,
    `HA_ROUTER_ID=${shQuote(routerId.value)}`,
    `HA_PRIORITY=${shQuote(priority)}`,
    `HA_AUTH_PASS=${shQuote(oneLine(vrrpPass.value).slice(0, 8))}`,
  ]
  if (showUnicast.value && oneLine(localIp) && oneLine(peerIp)) {
    lines.push(`HA_LOCAL_IP=${shQuote(localIp)}`, `HA_PEER_IP=${shQuote(peerIp)}`)
  }
  return `cat <<'EOF' | sudo tee /opt/authway-server/ha.env >/dev/null
${lines.join('\n')}
EOF
sudo chmod 600 /opt/authway-server/ha.env
sudo /opt/authway-server/deploy/ha/install-ha.sh`
}
</script>

<template>
  <div class="space-y-6">
    <UiNotice v-if="loadError" tone="error">{{ loadError }}</UiNotice>

    <UiNotice v-if="disabledRedirectTarget" tone="info" title="HA disabled — switching off Virtual IP">
      <p>
        The shared Virtual IP is detaching within ~2–4 seconds. Redirecting browser to the direct server URL:
        <a :href="disabledRedirectTarget" class="font-mono font-semibold underline">{{ disabledRedirectTarget }}</a>
      </p>
    </UiNotice>

    <UiNotice v-if="peerWarning" tone="warning" title="Peer node notice">{{ peerWarning }}</UiNotice>

    <!-- STATE 1: Initial / Disabled (Clean landing card with only "Enable HA Failover") -->
    <section v-if="ha && !ha.enabled && !wizardOpen" :class="card">
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div class="max-w-xl">
          <div class="flex flex-wrap items-center gap-2.5">
            <h2 class="text-base font-semibold">High Availability failover</h2>
            <UiBadge tone="gray">Disabled</UiBadge>
          </div>
          <p class="mt-2 text-sm text-slate-600 dark:text-slate-300">
            Pair this server with a second Authway Server node for Warm-Standby Active–Passive failover. WireGuard tunnels,
            users, active VPN sessions, and Web UI TLS certificates stay mirrored automatically, with optional floating Virtual IP failover.
          </p>
          <p class="mt-2 text-xs text-slate-500 dark:text-slate-400">
            Database encryption:
            <strong>{{ ha.secrets_encrypted ? 'Enabled (ensure both hosts share the same secrets-key)' : 'Unencrypted' }}</strong>
            <template v-if="ha.has_secret && ha.peer_url">
              · Previous peer saved (<span class="font-mono">{{ ha.peer_url }}</span>)
            </template>
          </p>
        </div>

        <div class="flex shrink-0 flex-wrap items-center gap-2">
          <UiButton
            v-if="ha.has_secret"
            type="button"
            variant="ghost"
            :disabled="disabling"
            @click="forgetSavedSecret"
          >
            Forget saved secret
          </UiButton>
          <UiButton type="button" variant="primary" @click="startWizard">
            Enable HA Failover
          </UiButton>
        </div>
      </div>
    </section>

    <!-- STATE 2: Guided Step-by-Step Setup Wizard -->
    <section v-else-if="wizardOpen" :class="card">
      <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
        <div>
          <h2 class="text-base font-semibold">Set up HA Failover</h2>
          <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Guided setup to choose node roles, pair both servers, and configure Virtual IP failover.
          </p>
        </div>
        <UiButton type="button" size="sm" variant="ghost" @click="cancelWizard">Cancel</UiButton>
      </div>

      <!-- Stepper Bar -->
      <ol class="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
        <li v-for="entry in wizardSteps" :key="entry.step">
          <button
            type="button"
            class="flex w-full items-center gap-2 rounded-lg border px-3 py-2 text-left text-xs font-medium transition-colors"
            :class="
              wizardStep === entry.step
                ? 'border-sky-500 bg-sky-50 text-sky-900 dark:border-sky-400 dark:bg-sky-950/40 dark:text-sky-200'
                : wizardStep > entry.step
                  ? 'border-emerald-200 bg-emerald-50/50 text-emerald-800 dark:border-emerald-900/50 dark:bg-emerald-950/20 dark:text-emerald-300'
                  : 'border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400'
            "
            @click="goToWizardStep(entry.step)"
          >
            <span
              class="flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-bold"
              :class="
                wizardStep === entry.step
                  ? 'bg-sky-600 text-white'
                  : wizardStep > entry.step
                    ? 'bg-emerald-600 text-white'
                    : 'bg-slate-200 text-slate-600 dark:bg-slate-700 dark:text-slate-300'
              "
            >
              {{ wizardStep > entry.step ? '✓' : entry.step }}
            </span>
            <span class="truncate">{{ entry.label }}</span>
          </button>
        </li>
      </ol>

      <form class="mt-6 space-y-5" novalidate @submit.prevent="onWizardSubmit">
        <!-- WIZARD STEP 1: Role & Failover Mode -->
        <div v-if="wizardStep === 1" class="space-y-4">
          <div>
            <h3 class="text-sm font-semibold">1. Which device should be Active, Passive, or Automatic?</h3>
            <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Choose <strong>Automatic</strong> when using a floating Virtual IP (<span class="font-mono">keepalived</span>), or explicitly assign <strong>Active</strong> vs <strong>Passive</strong> if you don’t use a Virtual IP.
            </p>
          </div>

          <div class="grid gap-3 md:grid-cols-3">
            <button
              v-for="opt in roleCards"
              :key="opt.value"
              type="button"
              class="flex flex-col justify-between rounded-lg border p-3.5 text-left transition-colors"
              :class="
                mode === opt.value
                  ? 'border-sky-500 bg-sky-50/60 ring-1 ring-sky-500 dark:border-sky-400 dark:bg-sky-950/30'
                  : 'border-slate-200 hover:border-slate-300 dark:border-slate-700 dark:hover:border-slate-600'
              "
              @click="mode = opt.value; dirty = true"
            >
              <div>
                <div class="text-sm font-semibold text-slate-900 dark:text-slate-100">{{ opt.title }}</div>
                <span class="mt-0.5 inline-block text-[11px] font-medium text-sky-700 dark:text-sky-300">{{ opt.tag }}</span>
                <p class="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">{{ opt.subtitle }}</p>
              </div>
              <div class="mt-3 space-y-1 border-t border-slate-200/70 pt-2.5 text-[11px] text-slate-500 dark:border-slate-700/60 dark:text-slate-400">
                <div><strong>This server:</strong> {{ opt.thisPreview }}</div>
                <div><strong>Peer server:</strong> {{ opt.peerPreview }}</div>
              </div>
            </button>
          </div>

          <UiNotice v-if="ha?.secrets_encrypted" tone="info">
            Database encryption is enabled. Make sure both hosts use the exact same <span class="font-mono">secrets-key</span> file before pairing.
          </UiNotice>
        </div>

        <!-- WIZARD STEP 2: Nodes & Secret -->
        <div v-else-if="wizardStep === 2" class="space-y-4">
          <div>
            <h3 class="text-sm font-semibold">2. Connect this server with its Peer node</h3>
            <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Enter the physical LAN URL of both servers so each node clearly identifies which IP is Active vs Standby.
            </p>
          </div>

          <div class="grid gap-4 sm:grid-cols-2">
            <UiInput
              v-model="selfUrl"
              label="This node URL"
              placeholder="https://192.168.100.108:8443"
              mono
              :error="fieldMessage(fieldErrors.self_url)"
              help="Physical LAN URL of THIS server (never the Virtual IP)."
              @update:model-value="dirty = true"
            />
            <div>
              <UiInput
                v-model="peerUrl"
                label="Peer node URL"
                placeholder="https://192.168.100.110:8443"
                mono
                :error="fieldMessage(fieldErrors.peer_url)"
                help="Physical LAN URL of the OTHER Authway node."
                @update:model-value="dirty = true"
              />
              <p v-if="peerUrlSelfWarning" class="mt-1.5 text-xs font-medium text-amber-700 dark:text-amber-300">
                {{ peerUrlSelfWarning }}
              </p>
            </div>
          </div>

          <div>
            <UiInput
              v-model="secret"
              label="Shared HA secret"
              type="password"
              autocomplete="new-password"
              :placeholder="ha?.has_secret ? 'Saved — leave blank to keep existing secret' : 'Click Generate or paste ≥ 16 chars'"
              :error="fieldMessage(fieldErrors.secret)"
              help="Shared AES-256-GCM + HMAC key for node-to-node replication."
              @update:model-value="dirty = true; generatedSecret = ''"
            />
            <div class="mt-1.5 flex flex-wrap items-center gap-2">
              <UiButton type="button" size="sm" icon="key" @click="generateSecret">Generate secret</UiButton>
              <UiButton
                v-if="generatedSecret"
                type="button"
                size="sm"
                icon="copy"
                @click="copyText(generatedSecret, 'Shared HA secret')"
              >
                Copy secret
              </UiButton>
            </div>
          </div>

          <div class="rounded-lg border border-slate-200 p-3.5 dark:border-slate-800">
            <UiToggle
              v-model="pairPeerRemote"
              label="Also configure Peer node automatically from here (1-click setup)"
              description="Recommended for initial setup: logs into Peer’s Admin API once over HTTPS, pushes the matching config, then logs out. Leave off when re-enabling after Disable HA."
              @update:model-value="userToggledPairRemote = true"
            />
            <div v-if="pairPeerRemote" class="mt-3 grid gap-3 sm:grid-cols-3">
              <UiInput
                v-model="peerUsername"
                label="Peer Admin username"
                placeholder="admin"
                autocomplete="off"
                :error="fieldMessage(fieldErrors.peer_username)"
              />
              <UiInput
                v-model="peerPassword"
                label="Peer Admin password"
                type="password"
                autocomplete="new-password"
                placeholder="Peer admin password"
                :error="fieldMessage(fieldErrors.peer_password)"
              />
              <UiInput
                v-if="needPeerOtp || peerCode"
                v-model="peerCode"
                label="Peer 2FA code"
                placeholder="6-digit code"
                mono
                :error="fieldMessage(fieldErrors.peer_code)"
              />
            </div>
          </div>
        </div>

        <!-- WIZARD STEP 3: Virtual IP & Security -->
        <div v-else-if="wizardStep === 3" class="space-y-4">
          <div>
            <h3 class="text-sm font-semibold">3. Virtual IP &amp; security policy</h3>
            <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              VIP settings replicate from Active to Standby automatically. Direct node logins unlock immediately if VIP breaks or HA is disabled.
            </p>
          </div>

          <div class="grid gap-4 sm:grid-cols-2">
            <UiInput
              v-model="vipHost"
              label="Cluster Virtual IP (VIP)"
              :optional="mode !== 'auto'"
              mono
              placeholder="192.168.100.250"
              :error="fieldMessage(fieldErrors.vip_host)"
              help="Floating LAN IP managed by keepalived on both Linux hosts."
              @update:model-value="dirty = true"
            />
            <div class="flex items-center pt-1">
              <UiToggle
                v-model="vipOnly"
                label="Redirect node logins to VIP"
                :disabled="!vipHost.trim()"
                description="Admins opening physical node IPs are redirected to the VIP while it’s online."
                @update:model-value="dirty = true"
              />
            </div>
          </div>

          <div class="grid gap-4 sm:grid-cols-2">
            <UiInput
              v-model="intervalSeconds"
              label="Sync interval (seconds)"
              type="number"
              :error="fieldMessage(fieldErrors.interval_seconds)"
              help="2 to 3600 seconds (5s recommended)."
              @update:model-value="dirty = true"
            />
            <UiInput
              v-model="tlsFingerprint"
              label="Peer TLS SHA-256 pin"
              optional
              mono
              placeholder="Test peer below to 1-click fill"
              :error="fieldMessage(fieldErrors.tls_fingerprint)"
              help="Optional certificate pin against LAN MITM."
              @update:model-value="dirty = true"
            />
          </div>

          <div class="flex flex-wrap items-center gap-3">
            <UiButton type="button" size="sm" icon="check" :loading="testing" @click="runTest">
              Test peer connection
            </UiButton>
            <span class="text-xs text-slate-500 dark:text-slate-400">
              Works if Peer already shares the HA secret (or leave untested for brand-new 1-click pair).
            </span>
          </div>
        </div>

        <!-- WIZARD STEP 4: Review, Host VIP helper & Enable -->
        <div v-else class="space-y-4">
          <div>
            <h3 class="text-sm font-semibold">4. Review &amp; enable HA Failover</h3>
            <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Verify your cluster summary below, then click enable.
            </p>
          </div>

          <dl class="grid gap-3 rounded-lg border border-slate-200 bg-slate-50/70 p-4 text-xs sm:grid-cols-2 dark:border-slate-800 dark:bg-slate-800/40">
            <div>
              <dt class="text-slate-500 dark:text-slate-400">Role &amp; Mode</dt>
              <dd class="mt-0.5 font-semibold text-slate-900 dark:text-slate-100">{{ selectedRoleCard.title }}</dd>
            </div>
            <div>
              <dt class="text-slate-500 dark:text-slate-400">Peer provisioning</dt>
              <dd class="mt-0.5 font-semibold text-slate-900 dark:text-slate-100">
                {{ pairPeerRemote ? '1-click automatic pair' : ha?.has_secret ? 'Auto-wake dormant peer' : 'Manual on Peer node' }}
              </dd>
            </div>
            <div>
              <dt class="text-slate-500 dark:text-slate-400">This node → Peer node</dt>
              <dd class="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                {{ selfUrl || directNodeOrigin || '(this host)' }} ↔ {{ peerUrl }}
              </dd>
            </div>
            <div>
              <dt class="text-slate-500 dark:text-slate-400">Virtual IP &amp; Sync</dt>
              <dd class="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                {{ vipHost ? `${vipHost} (${vipOnly ? 'VIP-only' : 'Direct OK'})` : 'None' }} · {{ intervalSeconds }}s
              </dd>
            </div>
          </dl>

          <!-- Optional Host keepalived command preview right at the finish line when Auto + VIP -->
          <div v-if="mode === 'auto' && vipHost.trim()" class="rounded-lg border border-slate-200 dark:border-slate-800">
            <button
              type="button"
              class="flex w-full items-center justify-between px-4 py-2.5 text-left text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:text-slate-200 dark:hover:bg-slate-800/60"
              @click="showKeepalivedSnippet = !showKeepalivedSnippet"
            >
              <span>Host Virtual IP setup (<span class="font-mono">keepalived</span>) — run once on Linux hosts</span>
              <span>{{ showKeepalivedSnippet ? 'Hide ▲' : 'Show commands ▼' }}</span>
            </button>
            <div v-if="showKeepalivedSnippet" class="space-y-4 border-t border-slate-200 p-4 dark:border-slate-800">
              <div class="grid gap-3 sm:grid-cols-3">
                <UiInput v-model="vipCidr" label="VIP / CIDR" mono @update:model-value="vipCidrEdited = true" />
                <UiInput v-model="vipInterface" label="Host NIC" mono />
                <UiInput v-model="routerId" label="Router ID" mono />
                <UiInput v-model="primaryPriority" label="Node 1 priority" mono />
                <UiInput v-model="standbyPriority" label="Node 2 priority" mono />
                <div>
                  <UiInput v-model="vrrpPass" label="VRRP pass (8 ch)" mono />
                  <UiButton type="button" size="sm" class="mt-1" icon="key" @click="generateVrrpPass">Regenerate</UiButton>
                </div>
              </div>
              <UiToggle v-model="showUnicast" label="Use Unicast VRRP (if VLAN blocks multicast)" />
              <div v-if="showUnicast" class="grid gap-3 sm:grid-cols-2">
                <UiInput v-model="unicastPrimaryIp" label="Node 1 LAN IP" mono @update:model-value="unicastEdited = true" />
                <UiInput v-model="unicastStandbyIp" label="Node 2 LAN IP" mono @update:model-value="unicastEdited = true" />
                <UiButton type="button" size="sm" class="sm:col-span-2 w-fit" @click="swapUnicastIps">Swap IPs</UiButton>
              </div>
              <div class="grid gap-3 sm:grid-cols-2">
                <div class="rounded bg-slate-50 p-3 dark:bg-slate-800/60">
                  <div class="flex items-center justify-between text-xs font-semibold">
                    <span>Node 1 (Priority {{ primaryPriority }})</span>
                    <UiButton size="sm" icon="copy" @click="copyText(keepalivedEnvSnippet(primaryPriority, unicastPrimaryIp, unicastStandbyIp), 'Node 1 command')">Copy</UiButton>
                  </div>
                  <pre class="mt-2 overflow-x-auto font-mono text-[11px]">{{ keepalivedEnvSnippet(primaryPriority, unicastPrimaryIp, unicastStandbyIp) }}</pre>
                </div>
                <div class="rounded bg-slate-50 p-3 dark:bg-slate-800/60">
                  <div class="flex items-center justify-between text-xs font-semibold">
                    <span>Node 2 (Priority {{ standbyPriority }})</span>
                    <UiButton size="sm" icon="copy" @click="copyText(keepalivedEnvSnippet(standbyPriority, unicastStandbyIp, unicastPrimaryIp), 'Node 2 command')">Copy</UiButton>
                  </div>
                  <pre class="mt-2 overflow-x-auto font-mono text-[11px]">{{ keepalivedEnvSnippet(standbyPriority, unicastStandbyIp, unicastPrimaryIp) }}</pre>
                </div>
              </div>
            </div>
          </div>
        </div>

        <UiNotice v-if="formError" tone="error">{{ formError }}</UiNotice>

        <UiNotice
          v-if="testResult"
          :tone="testResult.ok ? 'info' : 'error'"
          :title="testResult.ok ? `Connected to peer (${testResult.duration_ms} ms)` : 'Peer connection failed'"
        >
          <template v-if="testResult.ok && testResult.peer">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div>
                Peer role: <strong>{{ testResult.peer.role }}</strong> · {{ testResult.peer.healthy ? 'Healthy' : 'Unhealthy' }}
                <p
                  v-if="testResult.peer.cert_fingerprint && !canPinPeerCert && testResult.peer.cert_fingerprint !== tlsFingerprint"
                  class="mt-1 text-xs opacity-85"
                >
                  Enable &amp; complete first sync before pinning so both nodes already share the same TLS certificate.
                </p>
              </div>
              <UiButton
                v-if="canPinPeerCert"
                type="button"
                size="sm"
                icon="key"
                @click="pinTestedCert"
              >
                Pin peer TLS cert
              </UiButton>
            </div>
          </template>
          <template v-else>{{ testResult.error }}</template>
        </UiNotice>

        <!-- Wizard Navigation Footer -->
        <div class="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-4 dark:border-slate-800">
          <UiButton v-if="wizardStep > 1" type="button" variant="secondary" @click="wizardStep = (wizardStep - 1) as 1 | 2 | 3">
            ← Back
          </UiButton>
          <span v-else />

          <div class="flex items-center gap-2">
            <UiButton v-if="wizardStep < 4" type="button" variant="primary" @click="nextWizardStep">
              Next →
            </UiButton>
            <UiButton v-else type="submit" variant="primary" :loading="saving">
              {{ pairPeerRemote ? 'Pair & Enable HA Failover' : 'Enable HA Failover' }}
            </UiButton>
          </div>
        </div>
      </form>
    </section>

    <!-- STATE 3: HA Active / Configured Management -->
    <section v-else-if="ha?.enabled" :class="card">
      <div class="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4 dark:border-slate-800">
        <div>
          <div class="flex flex-wrap items-center gap-2">
            <h2 class="text-base font-semibold">High Availability failover</h2>
            <UiBadge :tone="ha.role === 'active' ? 'green' : 'amber'" dot>
              {{ ha.role === 'active' ? `Active: ${activeNodeLabel}` : `Standby: ${standbyNodeLabel}` }}
            </UiBadge>
            <UiBadge v-if="ha.vip_host" :tone="ha.vip_alive ? 'sky' : 'amber'" dot>
              VIP {{ ha.vip_host }} · {{ ha.vip_alive ? 'Online' : 'Unreachable' }}
            </UiBadge>
          </div>
          <p class="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Active Primary: <span class="font-mono font-semibold text-slate-700 dark:text-slate-200">{{ activeNodeLabel }}</span>
            · Standby: <span class="font-mono font-semibold text-slate-700 dark:text-slate-200">{{ standbyNodeLabel }}</span>
          </p>
        </div>

        <UiButton type="button" size="sm" @click="goSyncLogs">
          View Sync &amp; Logs ›
        </UiButton>
      </div>

      <UiNotice
        v-if="autoModeNeedsKeepalived"
        tone="warning"
        title="Virtual IP / keepalived not active yet"
        class="mt-4"
      >
        Automatic failover keeps both servers in Standby until <span class="font-mono">keepalived</span> is installed on the Linux hosts
        and elects the Active Primary. Open <strong>Host Virtual IP (keepalived) install commands</strong> below and run them on both hosts.
      </UiNotice>

      <form class="mt-5 space-y-5" novalidate @submit.prevent="saveConfig">
        <div>
          <p class="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Role &amp; failover mode
          </p>
          <div class="grid gap-3 md:grid-cols-3">
            <button
              v-for="opt in roleCards"
              :key="opt.value"
              type="button"
              class="rounded-lg border p-3 text-left transition-colors"
              :class="
                mode === opt.value
                  ? 'border-sky-500 bg-sky-50/60 ring-1 ring-sky-500 dark:border-sky-400 dark:bg-sky-950/30'
                  : 'border-slate-200 hover:border-slate-300 dark:border-slate-700 dark:hover:border-slate-600'
              "
              @click="mode = opt.value; dirty = true"
            >
              <div class="text-sm font-semibold">{{ opt.title }}</div>
              <div class="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">{{ opt.thisPreview }}</div>
            </button>
          </div>
        </div>

        <div class="grid gap-4 sm:grid-cols-2">
          <UiInput
            v-model="selfUrl"
            label="This node URL"
            mono
            :error="fieldMessage(fieldErrors.self_url)"
            @update:model-value="dirty = true"
          />
          <div>
            <UiInput
              v-model="peerUrl"
              label="Peer node URL"
              mono
              :error="fieldMessage(fieldErrors.peer_url)"
              @update:model-value="dirty = true"
            />
            <p v-if="peerUrlSelfWarning" class="mt-1 text-xs font-medium text-amber-700 dark:text-amber-300">
              {{ peerUrlSelfWarning }}
            </p>
          </div>
        </div>

        <div class="grid gap-4 sm:grid-cols-2">
          <div>
            <UiInput
              v-model="secret"
              label="Shared HA secret"
              type="password"
              autocomplete="new-password"
              placeholder="Saved — leave blank to keep"
              :error="fieldMessage(fieldErrors.secret)"
              @update:model-value="dirty = true; generatedSecret = ''"
            />
            <div class="mt-1.5 flex items-center gap-2">
              <UiButton type="button" size="sm" icon="key" @click="generateSecret">Rotate secret</UiButton>
              <UiButton v-if="generatedSecret" type="button" size="sm" icon="copy" @click="copyText(generatedSecret, 'Shared HA secret')">
                Copy secret
              </UiButton>
            </div>
          </div>

          <UiInput
            v-model="intervalSeconds"
            label="Sync interval (seconds)"
            type="number"
            :error="fieldMessage(fieldErrors.interval_seconds)"
            @update:model-value="dirty = true"
          />
        </div>

        <div class="grid gap-4 border-t border-slate-100 pt-4 sm:grid-cols-2 dark:border-slate-800">
          <UiInput
            v-model="vipHost"
            label="Cluster Virtual IP (VIP)"
            optional
            mono
            :error="fieldMessage(fieldErrors.vip_host)"
            @update:model-value="dirty = true"
          />
          <div class="flex items-center pt-1">
            <UiToggle
              v-model="vipOnly"
              label="Redirect physical node logins to VIP"
              :disabled="!vipHost.trim()"
              description="Unlocks direct logins automatically if VIP fails or HA is disabled."
              @update:model-value="dirty = true"
            />
          </div>
        </div>

        <div class="grid gap-4 sm:grid-cols-2">
          <UiInput
            v-model="tlsFingerprint"
            label="Peer TLS SHA-256 pin"
            optional
            mono
            placeholder="Test peer below to 1-click fill"
            :error="fieldMessage(fieldErrors.tls_fingerprint)"
            @update:model-value="dirty = true"
          />
          <div class="flex items-end pb-1">
            <UiButton type="button" size="sm" icon="check" :loading="testing" @click="runTest">
              Test peer connection
            </UiButton>
          </div>
        </div>

        <UiNotice v-if="formError" tone="error">{{ formError }}</UiNotice>

        <UiNotice
          v-if="testResult"
          :tone="testResult.ok ? 'info' : 'error'"
          :title="testResult.ok ? `Connected to peer (${testResult.duration_ms} ms)` : 'Peer connection failed'"
        >
          <template v-if="testResult.ok && testResult.peer">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div>
                Peer role: <strong>{{ testResult.peer.role }}</strong> · {{ testResult.peer.healthy ? 'Healthy' : 'Unhealthy' }}
                <p
                  v-if="testResult.peer.cert_fingerprint && !canPinPeerCert && testResult.peer.cert_fingerprint !== tlsFingerprint"
                  class="mt-1 text-xs opacity-85"
                >
                  Enable &amp; complete first sync before pinning so both nodes already share the same TLS certificate.
                </p>
              </div>
              <UiButton
                v-if="canPinPeerCert"
                type="button"
                size="sm"
                icon="key"
                @click="pinTestedCert"
              >
                Pin peer TLS cert
              </UiButton>
            </div>
          </template>
          <template v-else>{{ testResult.error }}</template>
        </UiNotice>

        <!-- Collapsible Host Keepalived Snippet -->
        <div class="rounded-lg border border-slate-200 dark:border-slate-800">
          <button
            type="button"
            class="flex w-full items-center justify-between px-4 py-2.5 text-left text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:text-slate-200 dark:hover:bg-slate-800/60"
            @click="showKeepalivedSnippet = !showKeepalivedSnippet"
          >
            <span>Host Virtual IP (<span class="font-mono">keepalived</span>) install commands</span>
            <span>{{ showKeepalivedSnippet ? 'Hide ▲' : 'Show ▼' }}</span>
          </button>
          <div v-if="showKeepalivedSnippet" class="space-y-4 border-t border-slate-200 p-4 dark:border-slate-800">
            <div class="grid gap-3 sm:grid-cols-3">
              <UiInput v-model="vipCidr" label="VIP / CIDR" mono @update:model-value="vipCidrEdited = true" />
              <UiInput v-model="vipInterface" label="Host NIC" mono />
              <UiInput v-model="routerId" label="Router ID" mono />
              <UiInput v-model="primaryPriority" label="Node 1 priority" mono />
              <UiInput v-model="standbyPriority" label="Node 2 priority" mono />
              <div>
                <UiInput v-model="vrrpPass" label="VRRP pass (8 ch)" mono />
                <UiButton type="button" size="sm" class="mt-1" icon="key" @click="generateVrrpPass">Regenerate</UiButton>
              </div>
            </div>
            <UiToggle v-model="showUnicast" label="Use Unicast VRRP (if VLAN blocks multicast)" />
            <div v-if="showUnicast" class="grid gap-3 sm:grid-cols-2">
              <UiInput v-model="unicastPrimaryIp" label="Node 1 LAN IP" mono @update:model-value="unicastEdited = true" />
              <UiInput v-model="unicastStandbyIp" label="Node 2 LAN IP" mono @update:model-value="unicastEdited = true" />
              <UiButton type="button" size="sm" class="sm:col-span-2 w-fit" @click="swapUnicastIps">Swap IPs</UiButton>
            </div>
            <div class="grid gap-3 sm:grid-cols-2">
              <div class="rounded bg-slate-50 p-3 dark:bg-slate-800/60">
                <div class="flex items-center justify-between text-xs font-semibold">
                  <span>Node 1 (Priority {{ primaryPriority }})</span>
                  <UiButton size="sm" icon="copy" @click="copyText(keepalivedEnvSnippet(primaryPriority, unicastPrimaryIp, unicastStandbyIp), 'Node 1 command')">Copy</UiButton>
                </div>
                <pre class="mt-2 overflow-x-auto font-mono text-[11px]">{{ keepalivedEnvSnippet(primaryPriority, unicastPrimaryIp, unicastStandbyIp) }}</pre>
              </div>
              <div class="rounded bg-slate-50 p-3 dark:bg-slate-800/60">
                <div class="flex items-center justify-between text-xs font-semibold">
                  <span>Node 2 (Priority {{ standbyPriority }})</span>
                  <UiButton size="sm" icon="copy" @click="copyText(keepalivedEnvSnippet(standbyPriority, unicastStandbyIp, unicastPrimaryIp), 'Node 2 command')">Copy</UiButton>
                </div>
                <pre class="mt-2 overflow-x-auto font-mono text-[11px]">{{ keepalivedEnvSnippet(standbyPriority, unicastStandbyIp, unicastPrimaryIp) }}</pre>
              </div>
            </div>
          </div>
        </div>

        <div class="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-4 dark:border-slate-800">
          <div class="flex flex-wrap items-center gap-2">
            <UiButton type="button" variant="danger" :loading="disabling" @click="disableClusterHA">
              Disable HA Failover…
            </UiButton>
            <UiBadge v-if="dirty" tone="amber">Unsaved changes</UiBadge>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <UiButton v-if="dirty" type="button" variant="ghost" @click="discardChanges">Discard</UiButton>
            <UiButton type="submit" variant="primary" :loading="saving">Save &amp; apply</UiButton>
          </div>
        </div>
      </form>
    </section>
  </div>
</template>
