<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import { api, ApiError, type AdminAccount, type AdminDevice, type AdminInput, type Role } from '../../api'
import ConflictNotice from '../../components/ConflictNotice.vue'
import UiButton from '../../components/UiButton.vue'
import UiDrawer from '../../components/UiDrawer.vue'
import UiInput from '../../components/UiInput.vue'
import UiNotice from '../../components/UiNotice.vue'
import UiSelect from '../../components/UiSelect.vue'
import UiToggle from '../../components/UiToggle.vue'
import { useEditGuard } from '../../conflict'
import { ago, day, errorMessage, fieldMessage, generatePassword, policyText, roles } from '../../format'
import { notify, session } from '../../state'

const props = defineProps<{ open: boolean; admin: AdminAccount | null }>()
const emit = defineEmits<{ close: []; saved: [] }>()

const form = ref<AdminInput>({ username: '', full_name: '', role: 'operator', disabled: false, password: '' })
const errors = ref<Record<string, string>>({})
const error = ref('')
const busy = ref(false)
const devices = ref<AdminDevice[]>([])
const devicesLoading = ref(false)
const devicesError = ref('')
const revokingDeviceId = ref<number | null>(null)
let deviceLoadToken = 0
const own = computed(() => props.admin !== null && props.admin.id === session.me?.id)
const roleDescription = computed(() => roles.find((role) => role.value === form.value.role)?.description ?? '')
// another administrator saving this account meanwhile
const guard = useEditGuard((admin: AdminAccount) => ({ full_name: admin.full_name, role: admin.role, disabled: admin.disabled }), {
  full_name: 'Full name',
  role: 'Role',
  disabled: 'Disabled',
})
const conflict = guard.conflict

watch(
  () => props.open,
  (open) => {
    deviceLoadToken++
    if (!open) {
      devices.value = []
      devicesError.value = ''
      devicesLoading.value = false
      return
    }
    errors.value = {}
    error.value = ''
    const admin = props.admin
    guard.start(admin)
    form.value = admin
      ? { username: admin.username, full_name: admin.full_name, role: admin.role, disabled: admin.disabled }
      : { username: '', full_name: '', role: 'operator', disabled: false, password: generatePassword(session.me?.password_policy, true) }
    devices.value = []
    devicesError.value = ''
    if (admin) {
      void loadDevices(admin.id, deviceLoadToken)
    }
  },
)

async function loadDevices(adminId: number, token: number) {
  devicesLoading.value = true
  try {
    const list = await api.adminDevices(adminId)
    if (token !== deviceLoadToken) {
      return
    }
    devices.value = list
  } catch (e) {
    if (token === deviceLoadToken) {
      devicesError.value = errorMessage(e)
    }
  } finally {
    if (token === deviceLoadToken) {
      devicesLoading.value = false
    }
  }
}

async function revokeDevice(device: AdminDevice) {
  if (!props.admin) {
    return
  }
  revokingDeviceId.value = device.id
  try {
    await api.forgetAdminDevice(props.admin.id, device.id)
    devices.value = devices.value.filter((item) => item.id !== device.id)
    notify('Remembered browser revoked.')
  } catch (e) {
    notify(errorMessage(e), 'error')
  } finally {
    revokingDeviceId.value = null
  }
}

function regenerate() {
  form.value.password = generatePassword(session.me?.password_policy, true)
}

async function copyPassword() {
  try {
    await navigator.clipboard.writeText(form.value.password ?? '')
    notify('Password copied.')
  } catch {
    notify('Select the password and copy it.', 'error')
  }
}

async function save() {
  errors.value = {}
  error.value = ''
  busy.value = true
  let again = false
  try {
    if (props.admin) {
      await api.updateAdmin(props.admin.id, { ...form.value, password: undefined, version: guard.version.value })
      notify(`${form.value.username} saved.`)
    } else {
      await api.createAdmin(form.value)
      notify(`${form.value.username} added. Give them the password; they'll choose their own when they first log in.`)
    }
    emit('saved')
  } catch (e) {
    const { full_name, role, disabled } = form.value
    const merged = guard.refused(e, { full_name, role, disabled })
    if (merged) {
      Object.assign(form.value, merged.values)
      again = merged.again
      return
    }
    if (e instanceof ApiError && e.code === 'validation') {
      errors.value = e.fields
    }
    error.value = errorMessage(e)
  } finally {
    busy.value = false
    // only what the form doesn't show changed meanwhile: saved again with the new version
    if (again) {
      save()
    }
  }
}

function useTheirs() {
  Object.assign(form.value, guard.useTheirs())
}

const roleOptions = roles.map((role) => ({ value: role.value, label: role.label })) as { value: Role; label: string }[]
</script>

<template>
  <UiDrawer :open="open" :title="admin ? `Edit ${admin.username}` : 'Add administrator'" @close="emit('close')">
    <form id="admin-form" class="space-y-6" novalidate @submit.prevent="save">
      <ConflictNotice :conflict="conflict" noun="administrator" @theirs="useTheirs" />
      <UiInput
        v-model="form.username"
        label="Username"
        autocomplete="off"
        :disabled="Boolean(admin)"
        :error="fieldMessage(errors.username)"
        :help="admin ? 'Usernames can\'t be changed. To use a different name, add a new administrator.' : 'Letters, digits and . _ @ - only.'"
      />
      <UiInput v-model="form.full_name" label="Full name" optional :error="fieldMessage(errors.full_name)" />
      <div>
        <UiSelect v-model="form.role" label="Role" :options="roleOptions" :disabled="own" :error="fieldMessage(errors.role)" />
        <p class="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
          {{ own ? 'You can\'t change your own role.' : roleDescription }}
        </p>
      </div>
      <div v-if="!admin">
        <UiInput
          v-model="form.password!"
          label="Initial password"
          autocomplete="off"
          mono
          :error="fieldMessage(errors.password)"
          :helper="policyText(session.me?.password_policy, true)"
          help="Give this to them. They'll choose their own when they first log in."
        />
        <div class="mt-2 flex gap-2">
          <UiButton size="sm" icon="refresh" @click="regenerate">New password</UiButton>
          <UiButton size="sm" icon="copy" @click="copyPassword">Copy</UiButton>
        </div>
      </div>
      <UiToggle
        v-if="admin && !own"
        v-model="form.disabled"
        label="Disabled"
        help="The administrator is logged out now and can't log in again."
      />
      <div v-if="admin && (devicesLoading || devicesError || devices.length)" class="space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800">
        <p class="text-sm font-medium text-slate-900 dark:text-slate-100">Remembered browsers</p>
        <UiNotice v-if="devicesError" tone="error">{{ devicesError }}</UiNotice>
        <p v-else-if="devicesLoading" class="text-xs text-slate-500 dark:text-slate-400">Loading remembered browsers…</p>
        <ul v-else class="divide-y divide-slate-200 rounded-lg border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
          <li v-for="device in devices" :key="device.id" class="flex items-center justify-between gap-2 px-3 py-2 text-xs">
            <div class="min-w-0">
              <p class="font-mono font-medium text-slate-800 dark:text-slate-100">{{ device.last_used_from || 'Unknown IP' }}</p>
              <p class="text-slate-500 dark:text-slate-400">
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
      </div>
      <UiNotice v-if="error" tone="error">{{ error }}</UiNotice>
    </form>
    <template #footer>
      <UiButton @click="emit('close')">Cancel</UiButton>
      <UiButton type="submit" form="admin-form" variant="primary" :loading="busy">{{ admin ? 'Save' : 'Add administrator' }}</UiButton>
    </template>
  </UiDrawer>
</template>
