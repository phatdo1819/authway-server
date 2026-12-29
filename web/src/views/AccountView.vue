<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

import { api, ApiError, type AdminDevice } from '../api'
import UiBadge from '../components/UiBadge.vue'
import UiButton from '../components/UiButton.vue'
import UiInput from '../components/UiInput.vue'
import UiModal from '../components/UiModal.vue'
import UiNotice from '../components/UiNotice.vue'
import { ago, day, errorMessage, roleLabel, roles } from '../format'
import { checkSession, confirm, notify, session } from '../state'
import AuthenticatorSetup from './account/AuthenticatorSetup.vue'
import ChangePasswordForm from './account/ChangePasswordForm.vue'

const section = 'rounded-xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900'

const enrolling = ref(false)
const removing = ref(false)
const removePassword = ref('')
const removeError = ref('')
const removeBusy = ref(false)
const devices = ref<AdminDevice[]>([])
const devicesLoading = ref(true)
const devicesError = ref('')
const revokingDeviceId = ref<number | null>(null)

async function loadDevices() {
  devicesLoading.value = true
  try {
    devices.value = await api.myDevices()
    devicesError.value = ''
  } catch (e) {
    devicesError.value = errorMessage(e)
  } finally {
    devicesLoading.value = false
  }
}

onMounted(loadDevices)

const roleText = computed(() => roles.find((role) => role.value === session.me?.role)?.description ?? '')
const initials = computed(() => {
  const name = (session.me?.full_name || session.me?.username || '?').trim()
  const words = name.split(/\s+/).filter(Boolean)
  return (words.length > 1 ? words[0][0] + words[words.length - 1][0] : name.slice(0, 2)).toUpperCase()
})

async function enrolled() {
  enrolling.value = false
  await checkSession(true)
  await loadDevices()
  notify('Authenticator turned on. Your other web UI sessions have been logged out.')
}

function openRemove() {
  removePassword.value = ''
  removeError.value = ''
  removing.value = true
}

async function removeTotp() {
  removeError.value = ''
  removeBusy.value = true
  try {
    await api.removeMyTotp(removePassword.value)
    removing.value = false
    removePassword.value = ''
    await checkSession(true)
    await loadDevices()
    notify('Authenticator removed. From now on, you log in with just your password.')
  } catch (e) {
    removeError.value = e instanceof ApiError && e.code === 'validation' ? 'Wrong password.' : errorMessage(e)
  } finally {
    removeBusy.value = false
  }
}

async function revokeDevice(device: AdminDevice) {
  const ok = await confirm(
    'Revoke this remembered browser?',
    'Next time you log in from that browser, you will need an authenticator code again.',
    'Revoke',
  )
  if (!ok) {
    return
  }
  revokingDeviceId.value = device.id
  try {
    await api.forgetMyDevice(device.id)
    devices.value = devices.value.filter((item) => item.id !== device.id)
    notify('Remembered browser revoked.')
  } catch (e) {
    notify(errorMessage(e), 'error')
  } finally {
    revokingDeviceId.value = null
  }
}
</script>

<template>
  <div class="mx-auto max-w-3xl space-y-8">
    <div>
      <h1 class="text-2xl font-semibold tracking-tight">Your account</h1>
      <p class="mt-1 text-sm text-slate-500 dark:text-slate-400">How you log in to this web UI.</p>
    </div>

    <section :class="section">
      <div class="flex flex-wrap items-center gap-4">
        <span
          class="flex size-14 shrink-0 items-center justify-center rounded-full bg-sky-100 text-lg font-semibold text-sky-800 dark:bg-sky-500/15 dark:text-sky-300"
          aria-hidden="true"
        >
          {{ initials }}
        </span>
        <div class="min-w-0 flex-1">
          <p class="truncate text-lg font-semibold">{{ session.me?.full_name || session.me?.username }}</p>
          <p v-if="session.me?.full_name" class="truncate text-sm text-slate-500 dark:text-slate-400">{{ session.me.username }}</p>
        </div>
        <UiBadge tone="sky">{{ roleLabel(session.me?.role ?? 'viewer') }}</UiBadge>
      </div>
      <p class="mt-4 text-sm text-slate-600 dark:text-slate-300">{{ roleText }}</p>
      <p class="mt-1 text-xs text-slate-500 dark:text-slate-400">Another Administrator changes your role, in Administrators.</p>
    </section>

    <section :class="section">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-2">
          <h2 class="text-base font-semibold">Authenticator app</h2>
          <UiBadge :tone="session.me?.totp ? 'green' : 'gray'" dot>{{ session.me?.totp ? 'On' : 'Off' }}</UiBadge>
        </div>
        <div v-if="!enrolling" class="flex gap-2">
          <UiButton size="sm" icon="shield" @click="enrolling = true">{{ session.me?.totp ? 'Replace' : 'Set up' }}</UiButton>
          <UiButton v-if="session.me?.totp && !session.me.require_admin_mfa" size="sm" variant="danger" @click="openRemove">
            Remove
          </UiButton>
        </div>
      </div>
      <p class="mt-2 text-sm text-slate-600 dark:text-slate-300">
        <template v-if="session.me?.totp">After your password, the login asks for a code from your app.</template>
        <template v-else>You log in with just your password. With an authenticator app, a stolen password isn't enough to get in.</template>
      </p>
      <p v-if="session.me?.totp && session.me.require_admin_mfa" class="mt-1 text-xs text-slate-500 dark:text-slate-400">
        Settings require every administrator to use an authenticator. You can replace yours, but not remove it.
      </p>
      <div v-if="enrolling" class="mt-4 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
        <AuthenticatorSetup cancellable @done="enrolled" @cancel="enrolling = false" />
      </div>
    </section>

    <section :class="section">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 class="text-base font-semibold">Remembered browsers</h2>
          <p class="mt-1 text-sm text-slate-600 dark:text-slate-300">
            Browsers where you ticked “Remember this device” so they don't ask for an authenticator code on every login.
          </p>
        </div>
        <UiButton v-if="!devicesLoading" size="sm" @click="loadDevices">Refresh</UiButton>
      </div>
      <UiNotice v-if="devicesError" tone="error" class="mt-4">{{ devicesError }}</UiNotice>
      <p v-else-if="devicesLoading" class="mt-4 text-sm text-slate-500 dark:text-slate-400">Loading…</p>
      <ul v-else-if="devices.length" class="mt-4 divide-y divide-slate-200 rounded-lg border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
        <li v-for="device in devices" :key="device.id" class="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
          <div class="min-w-0">
            <p class="font-mono text-xs font-medium text-slate-800 dark:text-slate-100">
              {{ device.last_used_from || 'Unknown IP' }}
            </p>
            <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Last used {{ ago(device.last_used_at) }} · Expires {{ day(device.expires_at) }}
            </p>
          </div>
          <UiButton
            size="sm"
            variant="danger"
            :loading="revokingDeviceId === device.id"
            @click="revokeDevice(device)"
          >
            Revoke
          </UiButton>
        </li>
      </ul>
      <p v-else class="mt-4 text-sm text-slate-500 dark:text-slate-400">
        {{ session.me?.totp ? 'No remembered browsers right now.' : 'Turn on an authenticator app above before remembering browsers.' }}
      </p>
    </section>

    <section :class="section">
      <h2 class="text-base font-semibold">Password</h2>
      <div class="mt-4">
        <ChangePasswordForm @done="notify('Password changed. Your other web UI sessions have been logged out.')" />
      </div>
    </section>

    <section :class="[section, 'text-sm']">
      <h2 class="text-base font-semibold">Locked out?</h2>
      <p class="mt-2 text-slate-600 dark:text-slate-300">
        Another administrator can set a new password for you or remove your authenticator, under Administrators. Or run
        one of these on the Docker host:
      </p>
      <pre class="mt-2 overflow-x-auto rounded-md bg-slate-100 p-3 font-mono text-xs dark:bg-slate-800">docker exec authway-server authway-server reset-admin-password {{ session.me?.username }}
docker exec authway-server authway-server reset-admin-mfa {{ session.me?.username }}</pre>
    </section>

    <UiModal :open="removing" title="Remove your authenticator?" @close="removing = false">
      <form id="remove-totp" class="space-y-4" novalidate @submit.prevent="removeTotp">
        <p class="text-sm">The next logins ask only for the password. Type it to go on.</p>
        <UiInput v-model="removePassword" label="Your password" type="password" autocomplete="current-password" :error="removeError" />
      </form>
      <template #footer>
        <UiButton @click="removing = false">Cancel</UiButton>
        <UiButton type="submit" form="remove-totp" variant="danger" :loading="removeBusy">Remove</UiButton>
      </template>
    </UiModal>
  </div>
</template>
