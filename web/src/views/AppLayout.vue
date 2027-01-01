<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, provide, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { api, type Status } from '../api'
import AppIcon, { type IconName } from '../components/AppIcon.vue'
import UiButton from '../components/UiButton.vue'
import UiNotice from '../components/UiNotice.vue'
import { dateTime, day, errorMessage, roleLabel, sentence } from '../format'
import { every } from '../polling'
import { isAdmin, notify, session } from '../state'

const router = useRouter()
const route = useRoute()
const status = ref<Status | null>(null)
const menuOpen = ref(false)

const links = computed(() => {
  const list: { to: string; label: string; icon: IconName }[] = [
    { to: '/servers', label: 'WireGuard servers', icon: 'server' },
    { to: '/users', label: 'Users', icon: 'users' },
    { to: '/activity', label: 'Activity', icon: 'activity' },
    { to: '/system', label: 'System', icon: 'gauge' },
  ]
  if (isAdmin()) {
    list.push({ to: '/admins', label: 'Administrators', icon: 'lock' })
  }
  list.push({ to: '/settings', label: 'Settings', icon: 'settings' })
  return list
})

// for the link of the account, at the bottom of the menu
const initials = computed(() => {
  const name = (session.me?.full_name || session.me?.username || '?').trim()
  const words = name.split(/\s+/).filter(Boolean)
  return (words.length > 1 ? words[0][0] + words[words.length - 1][0] : name.slice(0, 2)).toUpperCase()
})

// /servers/2 is in the servers too
function active(path: string): boolean {
  return route.path === path || route.path.startsWith(path + '/')
}

async function refreshStatus() {
  try {
    status.value = await api.status()
  } catch {
    // the pages say it when the server doesn't answer
  }
}
// the pages call it after a change, so the warning of the top follows
provide('refreshStatus', refreshStatus)

// the password of the service account of Active Directory: expired, or about to
const passwordExpired = computed(() => (status.value?.directory?.password_expires ?? Infinity) * 1000 <= Date.now())

// the address of the Docker host changed: an Administrator says the router has the new routes
const confirming = ref(false)
async function confirmRoutes() {
  confirming.value = true
  try {
    await api.confirmHostAddresses()
    await refreshStatus()
  } catch (e) {
    notify(errorMessage(e), 'error')
  } finally {
    confirming.value = false
  }
}

let stop: (() => void) | undefined
onMounted(() => {
  refreshStatus()
  stop = every(15000, refreshStatus)
})
onBeforeUnmount(() => stop?.())
watch(
  () => route.fullPath,
  () => (menuOpen.value = false),
)

async function logout() {
  try {
    await api.logout()
  } catch {
    notify("Authway Server isn't responding. Your session ends anyway when you close the browser.", 'error')
  }
  session.me = null
  router.push({ name: 'login' })
}
</script>

<template>
  <div class="min-h-screen lg:flex">
    <header
      class="sticky top-0 z-30 flex items-center justify-between border-b border-slate-200 bg-white px-4 py-3 lg:hidden dark:border-slate-800 dark:bg-slate-900"
    >
      <div class="flex items-center gap-2.5">
        <img src="/icon.svg" alt="" width="28" height="28" />
        <span class="font-semibold">Authway Server</span>
      </div>
      <button
        type="button"
        class="rounded-md p-2 hover:bg-slate-100 dark:hover:bg-slate-800"
        :aria-expanded="menuOpen"
        aria-label="Menu"
        @click="menuOpen = !menuOpen"
      >
        <AppIcon :name="menuOpen ? 'close' : 'menu'" />
      </button>
    </header>

    <nav
      class="z-20 w-full shrink-0 flex-col border-r border-slate-200 bg-white lg:sticky lg:top-0 lg:flex lg:h-screen lg:w-64 dark:border-slate-800 dark:bg-slate-900"
      :class="menuOpen ? 'flex' : 'hidden'"
      aria-label="Main"
    >
      <div class="hidden items-center gap-3 px-5 py-5 lg:flex">
        <img src="/icon.svg" alt="" width="32" height="32" />
        <div>
          <p class="leading-tight font-semibold">Authway Server</p>
          <p class="text-xs text-slate-500 dark:text-slate-400">WireGuard with login</p>
        </div>
      </div>
      <ul class="flex-1 space-y-1 px-3 py-3 lg:py-0">
        <li v-for="link in links" :key="link.to">
          <RouterLink
            :to="link.to"
            class="flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium"
            :class="
              active(link.to)
                ? 'bg-sky-50 text-sky-800 dark:bg-sky-500/10 dark:text-sky-300'
                : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
            "
            :aria-current="active(link.to) ? 'page' : undefined"
          >
            <AppIcon :name="link.icon" />
            {{ link.label }}
          </RouterLink>
        </li>
      </ul>
      <div class="border-t border-slate-200 px-3 py-3 dark:border-slate-800">
        <div class="flex items-center justify-between gap-1">
          <RouterLink
            to="/account"
            class="flex min-w-0 flex-1 items-center gap-2.5 rounded-md px-2 py-1.5"
            :class="
              active('/account')
                ? 'bg-sky-50 text-sky-800 dark:bg-sky-500/10 dark:text-sky-300'
                : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
            "
            :aria-current="active('/account') ? 'page' : undefined"
            title="Your account: password and authenticator app"
          >
            <span
              class="flex size-8 shrink-0 items-center justify-center rounded-full bg-sky-100 text-xs font-semibold text-sky-800 dark:bg-sky-500/15 dark:text-sky-300"
              aria-hidden="true"
            >
              {{ initials }}
            </span>
            <span class="min-w-0">
              <span class="block truncate text-sm font-medium">{{ session.me?.username }}</span>
              <span class="block truncate text-xs text-slate-500 dark:text-slate-400">{{ roleLabel(session.me?.role ?? 'viewer') }}</span>
              <span class="sr-only">, your account</span>
            </span>
          </RouterLink>
          <button
            type="button"
            class="inline-flex shrink-0 items-center gap-1.5 rounded-md px-2 py-1.5 text-sm text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
            @click="logout"
          >
            <AppIcon name="logout" :size="18" />Log out
          </button>
        </div>
        <div v-if="status?.version" class="mt-2 flex flex-wrap items-center justify-between gap-1.5 px-2 text-xs text-slate-400 dark:text-slate-500">
          <span>Authway Server {{ status.version }}</span>
          <RouterLink
            v-if="status.update_available && status.latest_version && isAdmin()"
            :to="{ name: 'settings', query: { tab: 'updates' } }"
            class="rounded-full bg-sky-100 px-2 py-0.5 text-[11px] font-medium text-sky-800 hover:bg-sky-200 dark:bg-sky-500/20 dark:text-sky-300 dark:hover:bg-sky-500/30"
          >
            Update {{ status.latest_version }}
          </RouterLink>
        </div>
      </div>
    </nav>

    <main class="min-w-0 flex-1 px-4 py-6 sm:px-6 lg:px-10 lg:py-8">
      <UiNotice v-if="status?.ha_split_brain" tone="error" title="HA split-brain detected" class="mb-6">
        <p>
          Both this node and <span class="font-mono">{{ status.ha_peer_url }}</span> report the Active role. Replication is
          paused automatically to protect the database until only one node holds the Virtual IP.
        </p>
        <p class="mt-1.5">
          <RouterLink :to="{ name: 'system', query: { tab: 'ha' } }" class="font-medium underline underline-offset-2">
            Open System › High Availability
          </RouterLink>
        </p>
      </UiNotice>
      <UiNotice
        v-else-if="status?.ha_role === 'passive'"
        tone="warning"
        title="Warm-Standby Passive node (replica)"
        class="mb-6"
      >
        <p>
          Make everyday VPN, user, peer, and setting changes on the Active node (through your Virtual IP) rather than directly
          here — changes made directly on a Passive node are overwritten by replication from
          <span class="font-mono">{{ status.ha_peer_url }}</span>. If the Active node is offline, open
          <strong>System › High Availability</strong> to use <strong>Promote to Active</strong>.
        </p>
        <p class="mt-1.5">
          <RouterLink :to="{ name: 'system', query: { tab: 'ha' } }" class="font-medium underline underline-offset-2">
            Open System › High Availability
          </RouterLink>
        </p>
      </UiNotice>
      <UiNotice
        v-if="status?.update_available && status.latest_version && isAdmin() && !(route.name === 'settings' && route.query.tab === 'updates')"
        tone="info"
        :title="`New version ${status.latest_version} available`"
        class="mb-6"
      >
        <p>
          Authway Server <span class="font-mono">{{ status.latest_version }}</span> is published on GitHub Releases
          (currently running <span class="font-mono">{{ status.version }}</span>).
        </p>
        <p class="mt-1.5 flex flex-wrap items-center gap-4">
          <RouterLink :to="{ name: 'settings', query: { tab: 'updates' } }" class="font-medium underline underline-offset-2">
            Open Settings › Updates to upgrade
          </RouterLink>
          <a
            v-if="status.release_url"
            :href="status.release_url"
            target="_blank"
            rel="noopener noreferrer"
            class="font-medium underline underline-offset-2"
          >
            View release notes
          </a>
        </p>
      </UiNotice>
      <UiNotice v-if="status?.apply_error" tone="error" title="The configuration couldn't be applied" class="mb-6">
        <p class="break-words">{{ status.apply_error }}</p>
        <p class="mt-1">Authway Server retries every few seconds. Check the container log for details.</p>
      </UiNotice>
      <UiNotice v-if="status?.host_changes?.length" tone="warning" title="The Docker host's address changed" class="mb-6">
        <p>
          Your router still sends VPN traffic for the routed servers to the old address, so your networks can't reach the
          peers. Update these routes on the router:
        </p>
        <ul class="mt-1.5 space-y-0.5">
          <li v-for="change in status.host_changes" :key="change.tunnel" class="break-words">
            {{ change.server }}:
            <span class="font-mono font-medium">{{ change.tunnel }} via {{ change.address }}</span>, instead of via
            <span class="font-mono">{{ change.previous }}</span>
            <span class="opacity-75"> · since {{ dateTime(change.at) }}</span>
          </li>
        </ul>
        <p class="mt-1.5">Give the Docker host a fixed address (a DHCP reservation, for example) so this doesn't happen again.</p>
        <div v-if="isAdmin()" class="mt-3">
          <UiButton size="sm" icon="check" :loading="confirming" @click="confirmRoutes">I've updated the router</UiButton>
        </div>
        <p v-else class="mt-1.5">An Administrator clears this warning once the router has the new routes.</p>
      </UiNotice>
      <UiNotice
        v-if="status?.directory"
        :tone="status.directory.error || passwordExpired ? 'error' : 'warning'"
        title="Active Directory needs attention"
        class="mb-6"
      >
        <p v-if="status.directory.error" class="break-words whitespace-pre-line">
          The sync has failed since {{ dateTime(status.directory.failing_since ?? 0) }}. {{ sentence(status.directory.error) }}.
        </p>
        <p v-if="status.directory.held" :class="{ 'mt-1.5': status.directory.error }">
          A sync would disable {{ status.directory.held.toLocaleString() }} users at once, so it disabled no one. Check that they really
          left the group before you confirm it.
        </p>
        <p v-if="status.directory.password_expires" :class="{ 'mt-1.5': status.directory.error || status.directory.held }">
          The service account's password {{ passwordExpired ? 'expired' : 'expires' }} on
          {{ day(status.directory.password_expires) }}.
          <template v-if="!passwordExpired">Users from Active Directory can't log in after that.</template>
          Set a new one in Active Directory, then in Settings.
        </p>
        <p class="mt-1.5">
          <RouterLink
            v-if="isAdmin()"
            :to="{ name: 'settings', query: { tab: 'directory' } }"
            class="font-medium underline underline-offset-2"
          >
            Open Settings › Active Directory
          </RouterLink>
          <template v-else>An Administrator can fix this in Settings.</template>
        </p>
      </UiNotice>
      <RouterView />
    </main>
  </div>
</template>
