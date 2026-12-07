<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { Activity, CircleDot, EthernetPort, Network, Server, SlidersHorizontal } from 'lucide-vue-next'
import { useAppStore } from '@/stores/app'

// Carril estrecho: la pantalla es para las tramas. Las ejecuciones se eligen
// en la barra de la consola de cada herramienta.
const store = useAppStore()
const route = useRoute()

const NAV = [
  { to: '/iec104', name: 'IEC 104', icon: Activity },
  { to: '/modbus', name: 'Modbus', icon: Network },
  { to: '/record', name: 'Grabar', icon: CircleDot },
  { to: '/interfaces', name: 'Interfaces', icon: EthernetPort },
  { to: '/services', name: 'Servicios', icon: Server },
]

const live = computed(() => new Set(store.runs.filter((r) => r.state === 'running').map((r) => `/${r.tool}`)))
const item =
  'relative flex flex-col items-center gap-1 px-1 py-2.5 text-[11.5px] leading-none font-semibold transition-colors focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-epm-forest max-lg:min-w-[72px] max-lg:shrink-0'
const on = 'bg-epm-forest-50 text-epm-forest-800'
const off = 'text-epm-gray-600 hover:bg-epm-gray-50 hover:text-foreground'
const rail = 'absolute inset-y-0 left-0 w-[3px] bg-epm-forest max-lg:inset-x-0 max-lg:top-auto max-lg:h-[3px] max-lg:w-auto'
</script>

<template>
  <nav class="flex shrink-0 border-b border-border bg-white lg:w-[76px] lg:flex-col lg:border-r lg:border-b-0" aria-label="Herramientas">
    <ul class="flex min-w-0 flex-1 overflow-x-auto lg:block lg:flex-none lg:overflow-visible lg:pt-2">
      <li v-for="n in NAV" :key="n.to">
        <RouterLink :to="n.to" :class="[item, route.path === n.to ? on : off]" :aria-current="route.path === n.to ? 'page' : undefined">
          <span v-if="route.path === n.to" :class="rail" aria-hidden="true" />
          <span class="relative">
            <component :is="n.icon" :size="18" aria-hidden="true" />
            <!-- algo en marcha en esa herramienta -->
            <span v-if="live.has(n.to)" class="absolute -top-0.5 -right-1 size-2 rounded-full bg-epm-citric ring-2 ring-white" title="En marcha" />
          </span>
          {{ n.name }}
        </RouterLink>
      </li>
    </ul>
    <RouterLink
      to="/settings"
      :class="[item, 'lg:mt-auto lg:border-t lg:border-border max-lg:border-l max-lg:border-border', route.path === '/settings' ? on : off]"
      :aria-current="route.path === '/settings' ? 'page' : undefined"
    >
      <span v-if="route.path === '/settings'" :class="rail" aria-hidden="true" />
      <SlidersHorizontal :size="18" aria-hidden="true" />
      Ajustes
    </RouterLink>
  </nav>
</template>
