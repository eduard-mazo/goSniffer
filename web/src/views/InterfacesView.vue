<script setup lang="ts">
import { ref } from 'vue'
import { RefreshCw } from 'lucide-vue-next'
import Button from '@/components/ui/Button.vue'
import Panel from '@/components/ui/Panel.vue'
import { useAppStore } from '@/stores/app'
import { toast } from '@/composables/useToast'
import type { Interface } from '@/types'

const store = useAppStore()
const loading = ref(false)

async function refresh() {
  loading.value = true
  await store.loadInterfaces(true)
  loading.value = false
}

function value(i: Interface) {
  return i.friendly || i.name
}
function isDefault(i: Interface) {
  const d = store.settings.defaults.iface
  return !!d && (d === value(i) || d === i.name)
}
function toggleDefault(i: Interface) {
  const was = isDefault(i)
  store.settings.defaults.iface = was ? '' : value(i)
  toast(was ? 'Sin interfaz por defecto' : `«${value(i)}» por defecto`)
}
</script>

<template>
  <div class="flex flex-col gap-3 p-4 lg:h-full lg:px-6 lg:py-4">
    <header class="flex shrink-0 flex-wrap items-end justify-between gap-x-8 gap-y-3">
      <div>
        <h1 class="text-[22px] leading-tight font-bold">Interfaces</h1>
        <p class="mt-0.5 text-[13px] text-epm-gray-500">Use la del puerto espejo (SPAN) o el TAP. goSniffer solo escucha.</p>
      </div>
      <Button :disabled="loading" @click="refresh">
        <RefreshCw :class="loading ? 'animate-spin motion-reduce:animate-none' : ''" />Actualizar
      </Button>
    </header>

    <Panel class="min-h-0 lg:flex-1">
      <div class="min-h-0 flex-1 overflow-auto">
        <p v-if="store.interfaces === null" class="p-5 text-[13px] text-epm-gray-500">Buscando interfaces…</p>
        <p v-if="store.interfacesHint" class="m-5 rounded-lg border border-warning-dot bg-warning-bg px-4 py-3 text-[13px] font-semibold text-warning">
          {{ store.interfacesHint }}
        </p>
        <table v-if="store.interfaces?.length" class="w-full text-[13px]">
          <thead>
            <tr class="sticky top-0 z-10 bg-epm-gray-50 text-left text-epm-gray-500">
              <th scope="col" class="px-5 py-2 font-semibold">Interfaz</th>
              <th scope="col" class="px-4 py-2 font-semibold">Descripción</th>
              <th scope="col" class="px-4 py-2 font-semibold">Direcciones</th>
              <th scope="col" class="px-5 py-2"><span class="sr-only">Por defecto</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="i in store.interfaces" :key="i.name" class="border-t border-epm-gray-100 align-top hover:bg-epm-gray-50">
              <td class="px-5 py-2">
                <span class="font-semibold">{{ i.friendly || i.name }}</span>
                <span v-if="i.friendly" class="block font-mono text-[12px] text-epm-gray-500">{{ i.name }}</span>
              </td>
              <td class="px-4 py-2">{{ i.description }}<span v-if="!i.description" class="text-epm-gray-500">Sin descripción</span></td>
              <td class="px-4 py-2 font-mono text-[12px] whitespace-pre text-epm-gray-600">{{ (i.addresses ?? []).join('\n') }}</td>
              <td class="px-5 py-2 text-right">
                <Button :aria-pressed="isDefault(i)" title="Se usará en los formularios nuevos y al restablecerlos" @click="toggleDefault(i)">
                  {{ isDefault(i) ? 'Por defecto' : 'Usar por defecto' }}
                </Button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </Panel>
  </div>
</template>
