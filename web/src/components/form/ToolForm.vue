<script setup lang="ts">
import { computed, nextTick, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Bookmark, Copy, Play, RotateCcw, X } from 'lucide-vue-next'
import Button from '@/components/ui/Button.vue'
import Input from '@/components/ui/Input.vue'
import Select from '@/components/ui/Select.vue'
import FormField from './FormField.vue'
import { useAppStore } from '@/stores/app'
import { copyText, toast } from '@/composables/useToast'
import { clone } from '@/lib/utils'
import {
  buildArgs, changedIn, commandLine, fieldVisible, groupsFor, missing, modeOf, quoteArg, startLabel, type Group, type Tool,
} from '@/lib/tools'
import type { Command, FormValues } from '@/types'

const props = defineProps<{ tool: Tool; cmd: Command }>()
const emit = defineEmits<{ close: []; started: [] }>()
const store = useAppStore()
const router = useRouter()

store.formOf(props.tool.id) // lo crea si no existe
const values = computed<FormValues>(() => store.settings.forms[props.tool.id])
const groups = computed(() => groupsFor(props.tool, props.cmd))
const flagByName = computed(() => new Map(props.cmd.flags.map((f) => [f.name, f])))
const mode = computed(() => modeOf(values.value))
const args = computed(() => buildArgs(props.tool, props.cmd, values.value))
// Lo que impide empezar: falta el origen, o el equipo está protegido.
const problem = computed(() => (store.health?.state === 'stop' ? 'Equipo protegido: espere a que se recupere.' : missing(values.value)))
const starting = ref(false)

// La línea de comandos, con el comando resaltado y las opciones en gris.
const words = computed(() => {
  const n = props.cmd.path.split(' ').length
  return [store.info!.exe, ...args.value].map((a, i) => ({
    text: quoteArg(a),
    cls: i <= n ? 'font-semibold text-epm-forest-800' : a.startsWith('--') ? 'text-epm-gray-500' : '',
  }))
})

function visibleFields(g: Group) {
  return g.fields.filter((f) => flagByName.value.has(f.flag) && fieldVisible(f, mode.value))
}

/** Campos en filas: los «half» van de dos en dos. */
function rows(g: Group) {
  const out: (typeof g.fields)[] = []
  let pair: typeof g.fields | null = null
  for (const f of visibleFields(g)) {
    if (f.half) {
      if (!pair) out.push((pair = []))
      pair.push(f)
      if (pair.length === 2) pair = null
    } else {
      pair = null
      out.push([f])
    }
  }
  return out
}

function isOpen(g: Group) {
  return store.settings.open[`${props.tool.id}.${g.id}`] ?? !!g.open
}
function onToggle(g: Group, e: Event) {
  store.settings.open[`${props.tool.id}.${g.id}`] = (e.target as HTMLDetailsElement).open
}

function setMode(m: 'live' | 'file') {
  values.value._mode = m
}

// Preajustes
const presets = computed(() => store.settings.presets.filter((p) => p.tool === props.tool.id))
const presetKey = ref(0) // vuelve a «Cargar un preajuste» tras cargar uno
const naming = ref(false)
const presetName = ref('')
const nameInput = ref<InstanceType<typeof Input>>()

function loadPreset(id: string) {
  const p = presets.value.find((x) => x.id === id)
  if (!p) return
  store.settings.forms[props.tool.id] = clone(p.values)
  presetKey.value++
  toast(`«${p.name}» cargado`)
}

async function askName() {
  naming.value = true
  presetName.value = ''
  await nextTick()
  ;(nameInput.value?.$el as HTMLInputElement | undefined)?.focus()
}

function savePreset() {
  const name = presetName.value.trim()
  if (!name) return
  const existing = presets.value.find((p) => p.name.toLowerCase() === name.toLowerCase())
  if (existing) existing.values = clone(values.value)
  else store.settings.presets.push({ id: Math.random().toString(36).slice(2, 10), name, tool: props.tool.id, values: clone(values.value) })
  naming.value = false
  toast(existing ? `«${name}» actualizado` : `«${name}» guardado`)
}

function reset() {
  store.settings.forms[props.tool.id] = store.freshForm(props.tool.id)
  toast('Valores por defecto')
}

async function start() {
  starting.value = true
  try {
    const r = await store.startRun(props.tool.id, args.value)
    await router.push({ path: `/${props.tool.id}`, query: { run: r.id } })
    emit('started')
  } catch (e) {
    toast((e as Error).message, true)
  } finally {
    starting.value = false
  }
}
</script>

<template>
  <aside class="flex min-h-0 flex-col bg-white" aria-label="Opciones">
    <!-- Preajustes -->
    <div class="flex min-h-12 items-center gap-2 border-b border-border px-4 py-2">
      <template v-if="!naming">
        <h2 class="mr-1 text-[15px] font-semibold">Opciones</h2>
        <Select
          :key="presetKey"
          :model-value="''"
          :options="presets.map((p) => ({ value: p.id, label: p.name }))"
          :placeholder="presets.length ? 'Preajustes' : 'Sin preajustes'"
          :disabled="!presets.length"
          aria-label="Preajustes"
          @update:model-value="loadPreset"
        />
        <Button size="icon" title="Guardar como preajuste" @click="askName"><Bookmark /><span class="sr-only">Guardar como preajuste</span></Button>
        <Button size="icon" title="Valores por defecto" @click="reset"><RotateCcw /><span class="sr-only">Valores por defecto</span></Button>
        <Button size="icon" variant="ghost" title="Ocultar las opciones" @click="emit('close')"><X /><span class="sr-only">Ocultar las opciones</span></Button>
      </template>
      <form v-else class="flex w-full gap-2" @submit.prevent="savePreset" @keydown.esc="naming = false">
        <Input ref="nameInput" v-model="presetName" placeholder="Nombre" aria-label="Nombre del preajuste" />
        <Button type="submit">Guardar</Button>
        <Button @click="naming = false">Cancelar</Button>
      </form>
    </div>

    <!-- Grupos de opciones -->
    <div class="min-h-0 flex-1 overflow-y-auto">
      <details
        v-for="g in groups"
        :key="g.id"
        :open="isOpen(g)"
        class="group border-b border-epm-gray-100"
        @toggle="onToggle(g, $event)"
      >
        <summary :title="g.note" class="flex cursor-pointer list-none items-center gap-2 px-4 py-2.5 text-[14px] font-semibold select-none hover:bg-epm-gray-50 focus-visible:-outline-offset-2 [&::-webkit-details-marker]:hidden">
          <span class="mr-0.5 size-1.5 -rotate-45 border-r-[1.5px] border-b-[1.5px] border-epm-gray-400 transition-transform group-open:rotate-45" aria-hidden="true" />
          {{ g.title }}
          <span
            v-if="changedIn(g, cmd, values)"
            class="inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-full bg-epm-citric-50 px-1.5 text-[11px] font-bold text-epm-citric-700"
            :title="`${changedIn(g, cmd, values)} opciones cambiadas`"
          >{{ changedIn(g, cmd, values) }}</span>
        </summary>
        <div class="flex flex-col gap-3 px-4 pt-0.5 pb-4">
          <div v-if="g.id === 'source'" class="inline-flex self-start rounded-md border border-border bg-epm-gray-50 p-0.5" role="group" aria-label="Origen de los paquetes">
            <button
              v-for="[m, label] in ([['live', 'En vivo'], ['file', 'Fichero']] as const)"
              :key="m"
              type="button"
              :aria-pressed="mode === m"
              class="h-7 rounded px-3 text-[13px] text-epm-gray-600 aria-pressed:bg-white aria-pressed:font-semibold aria-pressed:text-epm-forest-800 aria-pressed:shadow-[0_0_0_1px_var(--color-border)] focus-visible:outline-2 focus-visible:outline-epm-forest"
              @click="setMode(m)"
            >{{ label }}</button>
          </div>
          <div v-for="(row, i) in rows(g)" :key="i" :class="row.length > 1 || row[0].half ? 'grid grid-cols-2 gap-3' : ''">
            <FormField v-for="f in row" :key="f.flag" :field="f" :flag="flagByName.get(f.flag)!" :values="values" :id-prefix="tool.id" />
          </div>
        </div>
      </details>
    </div>

    <!-- La línea de comandos y el arranque -->
    <div class="flex shrink-0 flex-col gap-2.5 border-t border-border bg-white px-4 pt-3 pb-4">
      <pre class="m-0 max-h-[96px] overflow-auto rounded-md border border-epm-gray-100 bg-epm-gray-50 px-2.5 py-2 font-mono text-[12px] leading-relaxed break-words whitespace-pre-wrap text-epm-gray-700" aria-label="Línea de comandos"><template v-for="(w, i) in words" :key="i"><template v-if="i"> </template><span :class="w.cls">{{ w.text }}</span></template></pre>
      <div class="flex items-center gap-2">
        <Button size="icon" title="Copiar la línea de comandos" @click="copyText(commandLine(store.info!.exe, args))">
          <Copy /><span class="sr-only">Copiar la línea de comandos</span>
        </Button>
        <p class="text-[12px] font-semibold text-warning" role="status">{{ problem }}</p>
        <Button variant="primary" size="lg" class="ml-auto" :disabled="!!problem || starting" @click="start">
          <Play />{{ startLabel(tool, values) }}
        </Button>
      </div>
    </div>
  </aside>
</template>
