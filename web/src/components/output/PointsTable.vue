<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { api } from '@/api/client'
import { clock, count } from '@/lib/format'
import type { PointsTable } from '@/types'

// La tabla de puntos (--points-out) de una ejecución, como la tabla de
// variables de ROCIO. Se relee cada 5 s mientras la ejecución sigue.
const props = defineProps<{ runId: string; running: boolean; query: string }>()

const data = ref<PointsTable | null>(null)
const error = ref('')
let timer: ReturnType<typeof setInterval> | undefined

async function load() {
  try {
    data.value = await api.get<PointsTable>(`/api/runs/${props.runId}/points`)
    error.value = ''
  } catch (e) {
    error.value = (e as Error).message
  }
}

watch(
  () => [props.runId, props.running] as const,
  ([, running]) => {
    void load()
    clearInterval(timer)
    if (running) timer = setInterval(() => void load(), 5000)
  },
  { immediate: true },
)
onUnmounted(() => clearInterval(timer))

const idx = computed(() => Object.fromEntries((data.value?.header ?? []).map((c, i) => [c, i])))
const col = (row: string[], c: string) => (idx.value[c] === undefined ? '' : (row[idx.value[c]] ?? ''))

const rows = computed(() => {
  const q = props.query.trim().toLowerCase()
  const all = data.value?.rows ?? []
  return q ? all.filter((r) => r.join(' ').toLowerCase().includes(q)) : all
})

function where(r: string[]) {
  const station = col(r, 'station')
  const st = station ? `${col(r, 'protocol') === 'modbus' ? 'unit' : 'CA'} ${station}` : ''
  return [col(r, 'device'), st, col(r, 'space'), col(r, 'address')].filter(Boolean).join(' ')
}
function value(r: string[]) {
  const unit = col(r, 'unit')
  return (col(r, 'text') || col(r, 'eng_value') || col(r, 'value')) + (unit ? ` ${unit}` : '')
}
</script>

<template>
  <div class="min-h-0 flex-1 overflow-auto">
    <div v-if="error && !data" class="mx-auto max-w-[52ch] px-6 py-12 text-center">
      <p class="text-[15px] font-semibold">Todavía no hay tabla de puntos</p>
      <p class="mt-1 text-[13px] text-epm-gray-500">{{ error }}</p>
    </div>
    <template v-else-if="data">
      <p class="border-b border-epm-gray-100 px-5 py-2 text-[13px] text-epm-gray-500">
        {{ count(rows.length) }} puntos<template v-if="query.trim()"> de {{ count(data.rows.length) }}</template>,
        tabla escrita a las {{ clock(data.mod) }}<template v-if="data.truncated"> (se muestran los 10 000 primeros)</template>.
        <span class="font-mono text-[12px]">{{ data.path }}</span>
      </p>
      <table class="w-full text-[13px] [&_th]:whitespace-nowrap">
        <thead>
          <tr class="sticky top-0 z-10 bg-epm-gray-50 text-left text-epm-gray-500">
            <th scope="col" class="px-5 py-2 font-semibold">Punto</th>
            <th scope="col" class="px-4 py-2 text-right font-semibold">Valor</th>
            <th scope="col" class="px-4 py-2 font-semibold">Calidad</th>
            <th scope="col" class="px-4 py-2 font-semibold">Tipo</th>
            <th scope="col" class="px-4 py-2 text-right font-semibold">Cambios</th>
            <th scope="col" class="px-4 py-2 text-right font-semibold">Mín.</th>
            <th scope="col" class="px-4 py-2 text-right font-semibold">Máx.</th>
            <th scope="col" class="px-4 py-2 font-semibold">Última vez</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(r, i) in rows" :key="i" class="border-t border-epm-gray-100 align-top hover:bg-epm-gray-50">
            <td class="min-w-[220px] px-5 py-1.5">
              <template v-if="col(r, 'name')">
                {{ col(r, 'name') }}
                <span class="block font-mono text-[12px] whitespace-nowrap text-epm-gray-500">{{ where(r) }}</span>
              </template>
              <span v-else class="font-mono text-[12px] text-epm-gray-600">{{ where(r) }}</span>
            </td>
            <td class="px-4 py-1.5 text-right font-mono text-[12px] whitespace-nowrap tabular-nums">{{ value(r) }}</td>
            <td class="px-4 py-1.5" :class="col(r, 'quality') && col(r, 'quality') !== 'good' ? 'font-semibold text-warning' : ''">{{ col(r, 'quality') }}</td>
            <td class="px-4 py-1.5 font-mono text-[12px] text-epm-gray-600">{{ col(r, 'type') }}</td>
            <td class="px-4 py-1.5 text-right font-mono text-[12px] whitespace-nowrap tabular-nums">{{ col(r, 'changes') }} de {{ col(r, 'updates') }}</td>
            <td class="px-4 py-1.5 text-right font-mono text-[12px] tabular-nums">{{ col(r, 'min') }}</td>
            <td class="px-4 py-1.5 text-right font-mono text-[12px] tabular-nums">{{ col(r, 'max') }}</td>
            <td class="px-4 py-1.5 font-mono text-[12px] whitespace-nowrap text-epm-gray-600">{{ clock(col(r, 'last_seen') || undefined) }}</td>
          </tr>
        </tbody>
      </table>
    </template>
  </div>
</template>
