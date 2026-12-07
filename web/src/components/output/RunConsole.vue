<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { ArrowDownToLine, Download, Search, SlidersHorizontal, Square, TriangleAlert, Undo2, X } from 'lucide-vue-next'
import Button from '@/components/ui/Button.vue'
import PointsTable from './PointsTable.vue'
import { api, streamRun } from '@/api/client'
import { OutputConsole, type ConsoleStats } from '@/lib/console'
import { argsToValues, argValue, commandLine, describeSource, type Tool } from '@/lib/tools'
import { DOT, runOption, stateLabel } from '@/lib/runs'
import { count, duration } from '@/lib/format'
import { useAppStore } from '@/stores/app'
import { toast } from '@/composables/useToast'
import type { Command } from '@/types'

// La consola es la página: una barra con el estado de la ejecución y su
// ritmo, otra con la búsqueda, y las tramas. La consola en sí (lib/console.ts)
// se dibuja fuera de Vue, para que una captura larga no ralentice el navegador.
const props = defineProps<{ tool: Tool; cmd: Command; runId: string | null; optionsOpen: boolean }>()
const emit = defineEmits<{ toggleOptions: []; openOptions: [] }>()
const store = useAppStore()
const router = useRouter()

const consoleEl = ref<HTMLElement>()
const run = computed(() => store.runs.find((r) => r.id === props.runId) ?? null)
const history = computed(() => store.runs.filter((r) => r.tool === props.tool.id))
const stats = ref<ConsoleStats>({ frames: 0, seen: 0, warnings: 0, shown: 0, filtered: false })
const query = ref('')
const warnOnly = ref(false)
const follow = ref(store.settings.console.follow)
const atBottom = ref(true)
const tab = ref<'out' | 'points'>('out')
const now = ref(Date.now())
const decodes = computed(() => props.tool.id !== 'record')
const hasPoints = computed(() => !!run.value && !!argValue(run.value.args, 'points-out'))
const live = computed(() => run.value?.state === 'running')

let out: OutputConsole | null = null
let stopStream: (() => void) | null = null

function placeholder(title: string, text = '') {
  const d = document.createElement('div')
  d.className = 'px-6 py-16 text-center font-sans'
  const p = document.createElement('p')
  p.className = 'text-[15px] font-semibold text-epm-gray-700'
  p.textContent = title
  d.append(p)
  if (text) {
    const q = document.createElement('p')
    q.className = 'mt-1 text-[13px] text-epm-gray-500'
    q.textContent = text
    d.append(q)
  }
  return d
}

// Ritmo: tramas por segundo durante el último minuto, una barra por segundo.
const RATE_SECONDS = 60
const rate = ref<number[]>([])
let lastSeen = 0
function sampleRate() {
  if (!live.value || !decodes.value) return
  const seen = stats.value.seen
  rate.value = [...rate.value, Math.max(0, seen - lastSeen)].slice(-RATE_SECONDS)
  lastSeen = seen
}
const perSecond = computed(() => {
  const last = rate.value.slice(-5)
  return last.length ? last.reduce((a, b) => a + b, 0) / last.length : 0
})
const rateMax = computed(() => Math.max(1, ...rate.value))

function show(id: string | null) {
  stopStream?.()
  stopStream = null
  if (!out) return
  out.reset()
  query.value = ''
  warnOnly.value = false
  out.query = ''
  out.warnOnly = false
  tab.value = 'out'
  atBottom.value = true
  rate.value = []
  lastSeen = 0
  store.shownRun = id
  if (!id) {
    out.setPlaceholder(
      placeholder(props.tool.id === 'record' ? 'Nada grabándose' : 'Sin tramas todavía', 'Elija el origen en Opciones y pulse Iniciar.'),
    )
    return
  }
  out.setPlaceholder(placeholder('Esperando tramas…'))
  stopStream = streamRun(
    id,
    0,
    (msg) => {
      if (msg.lines) out?.push(msg.lines, msg.skipped)
      if (msg.end) {
        store.updateRun(msg.end)
        if (out?.isEmpty) out.setPlaceholder(placeholder('Terminó sin escribir nada'))
      }
    },
    (e) => out?.setPlaceholder(placeholder('Esta ejecución ya no está disponible', e.message)),
  )
}

onMounted(() => {
  out = new OutputConsole(consoleEl.value!, {
    maxRecords: store.settings.console.max,
    onStats: (s) => (stats.value = s),
    onScroll: (b) => (atBottom.value = b),
  })
  out.follow = follow.value
  show(props.runId)
})

watch(() => props.runId, (id) => show(id))
watch(follow, (on) => {
  if (!out) return
  out.follow = on
  if (on) out.scrollToEnd()
})
watch(warnOnly, (on) => out?.setWarnOnly(on))

let searchTimer: ReturnType<typeof setTimeout> | undefined
watch(query, (q) => {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(() => out?.setQuery(q), 150)
})

const tick = setInterval(() => {
  now.value = Date.now()
  sampleRate()
}, 1000)
onUnmounted(() => {
  stopStream?.()
  clearInterval(tick)
  store.shownRun = null
})

const elapsed = computed(() => {
  const r = run.value
  if (!r) return ''
  const end = r.state === 'running' ? now.value : new Date(r.end!).getTime()
  return duration(end - new Date(r.start).getTime())
})
const source = computed(() => (run.value ? describeSource(run.value.args) : ''))
const line = computed(() => (run.value ? commandLine(store.info!.exe, run.value.args) : ''))

function pick(id: string) {
  void router.push({ path: `/${props.tool.id}`, query: { run: id } })
}

async function stop() {
  try {
    await api.post(`/api/runs/${props.runId}/stop`)
  } catch (e) {
    toast((e as Error).message, true)
  }
  void store.pollRuns()
}

function loadIntoForm() {
  store.settings.forms[props.tool.id] = argsToValues(props.cmd, run.value!.args)
  emit('openOptions')
  toast('Opciones cargadas')
}

async function remove() {
  try {
    await api.del(`/api/runs/${props.runId}`)
  } catch (e) {
    return toast((e as Error).message, true)
  }
  store.runs = store.runs.filter((r) => r.id !== props.runId)
  await router.replace({ path: `/${props.tool.id}` })
}

function download() {
  if (!out || !run.value) return
  const stamp = new Date(run.value.start).toISOString().replace(/[-:]/g, '').slice(0, 15)
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([out.text()], { type: 'text/plain;charset=utf-8' }))
  a.download = `${props.tool.id}-${stamp}.txt`
  document.body.append(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}
</script>

<template>
  <section class="flex min-h-[480px] min-w-0 flex-col bg-white lg:min-h-0" :aria-label="tool.name">
    <!-- Barra de la ejecución -->
    <div class="flex min-h-12 shrink-0 flex-wrap items-center gap-x-4 gap-y-2 border-b border-border px-4 py-2">
      <h1 class="text-[16px] font-bold">{{ tool.name }}</h1>
      <select
        v-if="history.length"
        :value="runId ?? ''"
        class="h-8 max-w-[260px] min-w-0 rounded-md border border-input bg-white px-2 font-mono text-[12px] text-epm-gray-700 hover:border-epm-gray-300 focus:border-epm-forest focus:outline-none"
        aria-label="Ejecución"
        :title="line"
        @change="pick(($event.target as HTMLSelectElement).value)"
      >
        <option v-for="r in history" :key="r.id" :value="r.id">{{ runOption(r, describeSource(r.args)) }}</option>
      </select>
      <template v-if="run">
        <span class="inline-flex items-center gap-1.5 text-[13px] font-semibold" :class="run.state === 'guarded' ? 'text-warning' : ''" :title="run.state === 'guarded' ? 'Se quedó sin memoria, CPU o disco: el motivo está al final de la salida' : undefined">
          <span class="size-2 rounded-full" :class="DOT[run.state]" />{{ stateLabel(run) }}
        </span>
        <span class="font-mono text-[12px] text-epm-gray-500 tabular-nums">{{ elapsed }}</span>
      </template>

      <span class="flex-1" />

      <!-- Ritmo del último minuto -->
      <div v-if="live && decodes" class="flex items-center gap-2" :title="`Tramas por segundo durante el último minuto`">
        <span class="flex h-5 w-[120px] items-end gap-px" aria-hidden="true">
          <span
            v-for="(v, i) in rate"
            :key="i"
            class="w-[1px] flex-1 rounded-t-[1px] bg-epm-forest/70"
            :style="{ height: `${Math.max(v ? 12 : 4, (v / rateMax) * 100)}%`, opacity: v ? 1 : 0.35 }"
          />
        </span>
        <span class="font-mono text-[12px] text-epm-gray-600 tabular-nums">{{ perSecond < 10 ? perSecond.toFixed(1) : Math.round(perSecond) }}/s</span>
      </div>
      <p v-if="run && decodes" class="text-[13px] text-epm-gray-500 tabular-nums" aria-live="polite">
        <span class="font-semibold text-foreground">{{ count(stats.filtered ? stats.shown : stats.frames) }}</span>
        <template v-if="stats.filtered"> de {{ count(stats.frames) }}</template>
        tramas
      </p>
      <!-- El número de avisos es a la vez el filtro -->
      <button
        v-if="decodes && stats.warnings"
        type="button"
        :aria-pressed="warnOnly"
        title="Ver solo las tramas con avisos"
        class="inline-flex h-[26px] items-center gap-1 rounded-full border border-warning-dot bg-white px-2.5 text-[12.5px] font-semibold text-warning aria-pressed:bg-warning-bg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-epm-forest"
        @click="warnOnly = !warnOnly"
      >
        <TriangleAlert :size="13" aria-hidden="true" />{{ count(stats.warnings) }}
      </button>

      <template v-if="run">
        <Button v-if="run.state === 'running'" variant="stop" @click="stop"><Square />Detener</Button>
        <template v-else>
          <Button size="icon" title="Cargar estas opciones" @click="loadIntoForm"><Undo2 /><span class="sr-only">Cargar estas opciones</span></Button>
          <Button size="icon" title="Quitar de la lista" @click="remove"><X /><span class="sr-only">Quitar de la lista</span></Button>
        </template>
      </template>
      <Button :aria-pressed="optionsOpen" title="Mostrar u ocultar las opciones" @click="emit('toggleOptions')">
        <SlidersHorizontal />Opciones
      </Button>
    </div>

    <!-- Búsqueda y vista -->
    <div v-show="run" class="flex shrink-0 flex-wrap items-center gap-2 border-b border-epm-gray-100 bg-epm-gray-50/60 px-4 py-1.5">
      <div v-if="hasPoints" class="mr-1 flex gap-0.5" role="tablist">
        <button
          v-for="[id, label] in ([['out', 'Tramas'], ['points', 'Puntos']] as const)"
          :key="id"
          type="button"
          role="tab"
          :aria-selected="tab === id"
          class="h-8 border-b-2 border-transparent px-2.5 text-[13px] font-semibold text-epm-gray-500 aria-selected:border-epm-forest aria-selected:text-epm-forest-800 focus-visible:outline-2 focus-visible:outline-epm-forest"
          @click="tab = id"
        >{{ label }}</button>
      </div>
      <div v-if="decodes" class="relative max-w-[360px] min-w-[180px] flex-1">
        <Search :size="14" class="pointer-events-none absolute top-[9px] left-[9px] text-epm-gray-400" aria-hidden="true" />
        <input
          v-model="query"
          type="search"
          :placeholder="tab === 'out' ? 'IOA, IP, tipo…' : 'Punto, dirección…'"
          :aria-label="tab === 'out' ? 'Buscar en las tramas' : 'Buscar un punto'"
          class="h-8 w-full rounded-md border border-input bg-white pr-2.5 pl-[30px] text-[13px] placeholder:text-epm-gray-400 hover:border-epm-gray-300 focus:border-epm-forest focus:shadow-[0_0_0_3px_var(--color-epm-forest-50)] focus:outline-none"
        />
      </div>
      <span v-if="source" class="truncate font-mono text-[12px] text-epm-gray-500" :title="line">{{ source }}</span>
      <span class="flex-1" />
      <Button :aria-pressed="follow" title="Bajar con cada trama nueva" @click="follow = !follow">Seguir</Button>
      <Button size="icon" title="Descargar lo que se ve" @click="download"><Download /><span class="sr-only">Descargar</span></Button>
    </div>

    <div v-show="tab === 'out'" class="relative flex min-h-0 flex-1">
      <div
        ref="consoleEl"
        class="console min-h-[360px] flex-1 overflow-auto pt-1.5 pb-6 lg:min-h-0"
        :data-wrap="String(store.settings.console.wrap)"
        role="log"
        aria-label="Tramas"
        tabindex="0"
      />
      <Button
        v-if="run && !atBottom"
        class="absolute right-5 bottom-3.5 shadow-[0_2px_8px_rgba(26,26,26,.12)]"
        @click="out?.scrollToEnd()"
      ><ArrowDownToLine />Al final</Button>
    </div>
    <PointsTable v-if="tab === 'points' && run" :run-id="run.id" :running="run.state === 'running'" :query="query" />
  </section>
</template>
