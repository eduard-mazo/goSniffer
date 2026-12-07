<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import EpmLogo from './EpmLogo.vue'
import { useAppStore } from '@/stores/app'
import { bytes } from '@/lib/format'

const store = useAppStore()

// Lo que vigila la protección del equipo, en tres barras pequeñas.
const meters = computed(() => {
  const h = store.health
  if (!h) return []
  const out: { label: string; value: number; tip: string }[] = []
  if (h.cpu >= 0) out.push({ label: 'CPU', value: h.cpu, tip: `CPU del equipo: ${Math.round(h.cpu)} %` })
  if (h.mem >= 0) out.push({ label: 'Memoria', value: h.mem, tip: `Memoria del equipo en uso: ${Math.round(h.mem)} %\ngoSniffer: ${bytes(h.self)}` })
  const d = [...(h.disks ?? [])].sort((a, b) => a.freePct - b.freePct)[0]
  if (d) out.push({ label: 'Disco', value: 100 - d.freePct, tip: `Libre en la carpeta de trabajo: ${bytes(d.free)} (${Math.round(d.freePct)} %)` })
  return out
})
const warn = computed(() => store.health?.state === 'warn')
</script>

<template>
  <header class="sticky top-0 z-50 flex h-13 items-center justify-between gap-4 border-b border-border bg-white px-4 lg:px-5">
    <RouterLink to="/iec104" class="flex shrink-0 items-center gap-3 rounded focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-epm-forest" title="goSniffer">
      <EpmLogo :size="72" />
      <span class="border-l border-epm-gray-200 pl-3 text-[17px] font-bold text-epm-forest-800">goSniffer</span>
    </RouterLink>

    <div class="flex min-w-0 items-center gap-5 text-[13px]">
      <p v-if="store.problem" class="truncate font-semibold text-warning" role="status">{{ store.problem }}</p>
      <p v-else-if="warn" class="hidden truncate font-semibold text-warning xl:block" role="status" :title="store.health?.reason">
        {{ store.health?.reason }}
      </p>
      <!-- Recursos del equipo de captura -->
      <ul v-if="meters.length" class="hidden items-center gap-4 md:flex" aria-label="Recursos del equipo">
        <li v-for="m in meters" :key="m.label" class="flex items-center gap-1.5" :title="m.tip">
          <span class="text-epm-gray-500">{{ m.label }}</span>
          <span class="h-1.5 w-9 overflow-hidden rounded-full bg-epm-gray-100" aria-hidden="true">
            <span
              class="block h-full rounded-full transition-[width] duration-500"
              :class="m.value >= 85 ? 'bg-warning-dot' : 'bg-epm-forest'"
              :style="{ width: `${Math.min(100, Math.max(2, m.value))}%` }"
            />
          </span>
          <span class="w-[5ch] text-right font-mono text-[12px] tabular-nums" :class="m.value >= 85 ? 'font-semibold text-warning' : 'text-epm-gray-600'">{{ Math.round(m.value) }} %</span>
        </li>
      </ul>
      <p v-if="store.info" class="hidden truncate text-epm-gray-500 sm:block">
        <span class="font-semibold text-foreground">{{ store.info.host }}</span>
      </p>
    </div>
  </header>
</template>
