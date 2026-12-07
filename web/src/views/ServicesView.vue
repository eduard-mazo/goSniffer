<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { Copy, Play, Square, Trash2, X } from 'lucide-vue-next'
import Button from '@/components/ui/Button.vue'
import Field from '@/components/ui/Field.vue'
import Input from '@/components/ui/Input.vue'
import Panel from '@/components/ui/Panel.vue'
import Select from '@/components/ui/Select.vue'
import Switch from '@/components/ui/Switch.vue'
import { streamRun } from '@/api/client'
import { TOOLS, buildArgs, commandLine, missing, modeOf, toolById } from '@/lib/tools'
import { useAppStore } from '@/stores/app'
import { copyText, toast } from '@/composables/useToast'

const store = useAppStore()
const route = useRoute()
const router = useRouter()
const isWin = computed(() => store.info?.goos === 'windows')

for (const t of TOOLS) store.formOf(t.id) // los formularios existen antes de leerlos
store.settings.svcForm ??= { name: 'goSniffer-record', source: 'form:record', display: '', description: '', log: '', workdir: '', manual: false, start: true }
const svc = store.settings.svcForm

const sources = computed(() => [
  ...TOOLS.map((t) => ({ value: `form:${t.id}`, label: `Formulario actual de ${t.name}` })),
  ...store.settings.presets.filter((p) => toolById[p.tool]).map((p) => ({ value: `preset:${p.id}`, label: `Preajuste de ${toolById[p.tool].name}: ${p.name}` })),
])
if (!sources.value.some((s) => s.value === svc.source)) svc.source = 'form:record'

/** El comando que ejecutará el servicio: el de un formulario o un preajuste. */
const command = computed(() => {
  const [kind, id] = svc.source.split(':')
  let toolId = id
  let values
  if (kind === 'form') values = store.formOf(id)
  else {
    const p = store.settings.presets.find((x) => x.id === id)
    if (!p) return null
    toolId = p.tool
    values = p.values
  }
  const tool = toolById[toolId]
  return { tool, values, args: buildArgs(tool, store.commands[tool.path], values) }
})

const installArgs = computed(() => {
  const a = ['service', 'install', svc.name.trim()]
  if (svc.display.trim()) a.push('--display-name', svc.display.trim())
  if (svc.description.trim()) a.push('--description', svc.description.trim())
  if (svc.log.trim()) a.push('--log', svc.log.trim())
  if (svc.workdir.trim()) a.push('--workdir', svc.workdir.trim())
  if (svc.manual) a.push('--manual')
  if (svc.start) a.push('--start')
  a.push('--', ...(command.value?.args ?? []))
  return a
})
const installLine = computed(() => commandLine(store.info!.exe, installArgs.value))

const problem = computed(() => {
  const c = command.value
  if (!svc.name.trim()) return 'Escriba el nombre del servicio.'
  if (!c) return 'Ese preajuste ya no existe.'
  if (modeOf(c.values) === 'file') return `Un servicio captura en vivo, y el ${svc.source.startsWith('form') ? 'formulario' : 'preajuste'} elegido lee un fichero.`
  const m = missing(c.values)
  return m ? `${c.tool.name}: ${m.toLowerCase()}` : ''
})
const advice = computed(() => {
  const c = command.value
  if (problem.value || !c || c.tool.id === 'record') return ''
  return c.values.quiet === true || c.values.quiet === 'true' ? '' : 'Active «Solo el resumen final» para que el log no crezca con cada trama.'
})

// Órdenes en curso: qué hacer con la lista cuando terminen bien.
const pending = new Map<string, { name: string; install: boolean; forget: boolean }>()

async function run(args: string[], name: string, forget = false) {
  try {
    const r = await store.startRun('services', args)
    pending.set(r.id, { name, install: args[1] === 'install', forget })
    await router.push({ path: '/services', query: { run: r.id } })
  } catch (e) {
    toast((e as Error).message, true)
  }
}

function act(verb: string, name: string) {
  if (verb === 'uninstall' && !confirm(`¿Desinstalar el servicio ${name}? Se detiene y se borra de Windows; los ficheros que grabó se conservan.`)) return
  void run(['service', verb, name], name, verb === 'uninstall')
}

const addName = ref('')
function remember(name: string) {
  if (!name || store.settings.services.some((s) => s.name.toLowerCase() === name.toLowerCase())) return
  store.settings.services.push({ name })
}
function forget(name: string) {
  store.settings.services = store.settings.services.filter((s) => s.name !== name)
}

// Resultado de la última orden
const shownId = computed(() => (route.query.run as string | undefined) ?? null)
const shownRun = computed(() => store.runs.find((r) => r.id === shownId.value) ?? null)
const output = ref('')
const result = ref<{ ok: boolean; text: string } | null>(null)
let stop: (() => void) | null = null

watch(
  shownId,
  (id) => {
    stop?.()
    output.value = ''
    result.value = null
    store.shownRun = id
    if (!id) return
    stop = streamRun(
      id,
      0,
      (msg) => {
        if (msg.lines) output.value += msg.lines.map((l) => l.t + '\n').join('')
        if (msg.end) {
          store.updateRun(msg.end)
          const ok = msg.end.state === 'done'
          result.value = { ok, text: ok ? 'Hecho.' : `Terminó con error${msg.end.exit > 0 ? ` (código ${msg.end.exit})` : ''}.` }
          const meta = pending.get(id)
          if (ok && meta?.install) remember(meta.name)
          if (ok && meta?.forget) forget(meta.name)
          pending.delete(id)
        }
      },
      (e) => (output.value = e.message),
    )
  },
  { immediate: true },
)
onUnmounted(() => {
  stop?.()
  store.shownRun = null
})
</script>

<template>
  <div class="flex flex-col gap-3 p-4 lg:px-6 lg:py-4">
    <header>
      <h1 class="text-[22px] leading-tight font-bold">Servicios</h1>
      <p class="mt-0.5 text-[13px] text-epm-gray-500">Capturas que arrancan con el equipo. Requieren abrir goSniffer como Administrador.</p>
    </header>

    <div class="flex max-w-[880px] flex-col gap-3">
      <p v-if="!isWin" class="rounded-lg border border-warning-dot bg-warning-bg px-4 py-3 text-[13px] text-epm-gray-700">
        <strong class="text-warning">Este equipo no es Windows:</strong> copie la línea de comandos al equipo de captura.
      </p>

      <Panel title="Instalar un servicio">
        <div class="grid gap-3.5 px-5 py-4 md:grid-cols-2">
          <Field label="Nombre del servicio" for="svc-name"><Input id="svc-name" v-model="svc.name" mono /></Field>
          <Field label="Qué ejecuta" for="svc-source" help="Las opciones salen del formulario o preajuste elegido; cámbielas allí.">
            <Select id="svc-source" v-model="svc.source" :options="sources" />
          </Field>
          <Field label="Nombre visible" flag="--display-name" for="svc-display">
            <Input id="svc-display" v-model="svc.display" placeholder="Igual que el nombre" />
          </Field>
          <Field label="Descripción" flag="--description" for="svc-desc"><Input id="svc-desc" v-model="svc.description" /></Field>
          <Field label="Fichero de log" flag="--log" for="svc-log">
            <Input id="svc-log" v-model="svc.log" mono placeholder="%ProgramData%\goSniffer\logs\<nombre>.log" />
          </Field>
          <Field label="Directorio de trabajo" flag="--workdir" for="svc-wd" help="Las rutas relativas del comando se resuelven desde aquí.">
            <Input id="svc-wd" v-model="svc.workdir" mono placeholder="%ProgramData%\goSniffer" />
          </Field>
          <Switch v-model="svc.start" label="Arrancar al instalar" flag="--start" help="Lo pone en marcha en cuanto queda registrado." />
          <Switch v-model="svc.manual" label="Arranque manual" flag="--manual" help="Sin esto, arranca solo con el equipo." />
        </div>
        <div class="flex flex-col gap-2.5 border-t border-border px-5 pt-3 pb-4">
          <pre class="m-0 max-h-[120px] overflow-auto rounded-md border border-epm-gray-100 bg-epm-gray-50 px-2.5 py-2 font-mono text-[12px] leading-relaxed break-words whitespace-pre-wrap text-epm-gray-700">{{ installLine }}</pre>
          <div class="flex items-center gap-2">
            <Button size="icon" title="Copiar la línea de comandos" @click="copyText(installLine)"><Copy /><span class="sr-only">Copiar la línea de comandos</span></Button>
            <p class="text-[12px]" :class="problem ? 'font-semibold text-warning' : 'text-epm-gray-500'" role="status">{{ problem || advice }}</p>
            <Button variant="primary" size="lg" class="ml-auto" :disabled="!!problem || !isWin" @click="run(installArgs, svc.name.trim())">Instalar servicio</Button>
          </div>
        </div>
      </Panel>

      <Panel title="Servicios de goSniffer">
        <template #head>
          <form class="ml-auto flex gap-1.5" @submit.prevent="remember(addName.trim()); addName = ''">
            <Input v-model="addName" mono placeholder="goSniffer-iec104" aria-label="Nombre de un servicio ya instalado" />
            <Button type="submit">Añadir</Button>
          </form>
        </template>
        <p v-if="!store.settings.services.length" class="p-5 text-[13px] text-epm-gray-500">
          Aún no hay servicios. Instale uno arriba o añada uno existente por su nombre.
        </p>
        <ul>
          <li v-for="s in store.settings.services" :key="s.name" class="flex flex-wrap items-center gap-3 border-t border-epm-gray-100 px-5 py-2.5 first:border-t-0">
            <p class="min-w-0 flex-1 text-[14px] font-semibold">{{ s.name }}</p>
            <div class="flex flex-wrap justify-end gap-1.5">
              <Button :disabled="!isWin" @click="act('status', s.name)">Estado</Button>
              <Button :disabled="!isWin" @click="act('start', s.name)"><Play />Arrancar</Button>
              <Button :disabled="!isWin" @click="act('stop', s.name)"><Square />Detener</Button>
              <Button variant="danger" :disabled="!isWin" @click="act('uninstall', s.name)"><Trash2 />Desinstalar</Button>
              <Button size="icon" title="Quitar de esta lista (no toca el servicio)" @click="forget(s.name)"><X /><span class="sr-only">Olvidar {{ s.name }}</span></Button>
            </div>
          </li>
        </ul>
        <template v-if="shownId">
          <div class="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border px-5 py-2.5">
            <h3 class="text-[15px] font-semibold">Resultado</h3>
            <span v-if="shownRun" class="truncate font-mono text-[12px] text-epm-gray-500">{{ commandLine(store.info!.exe, shownRun.args) }}</span>
          </div>
          <pre class="m-0 max-h-[280px] overflow-auto border-t border-epm-gray-100 bg-epm-gray-50 px-5 py-2.5 font-mono text-[12px] leading-relaxed break-words whitespace-pre-wrap">{{ output }}<strong v-if="result" :class="result.ok ? '' : 'text-warning'">{{ result.text }}</strong></pre>
        </template>
      </Panel>
    </div>
  </div>
</template>
