<script setup lang="ts">
import { computed } from 'vue'
import { File, Folder } from 'lucide-vue-next'
import Button from '@/components/ui/Button.vue'
import Field from '@/components/ui/Field.vue'
import Input from '@/components/ui/Input.vue'
import Select from '@/components/ui/Select.vue'
import Switch from '@/components/ui/Switch.vue'
import { isChanged, valueOf, type Field as FieldDef } from '@/lib/tools'
import { dirOf, pickPath } from '@/composables/usePicker'
import { useAppStore } from '@/stores/app'
import type { Flag, FormValues } from '@/types'

// Un campo del formulario de una herramienta. Escribe directamente en
// values (el formulario guardado en los ajustes, que se guardan solos).
const props = defineProps<{ field: FieldDef; flag: Flag; values: FormValues; idPrefix: string }>()
const store = useAppStore()

const id = computed(() => `${props.idPrefix}-${props.flag.name}`)
const help = computed(() => props.field.help ?? props.flag.usage)
const changed = computed(() => isChanged(props.flag, props.values))
const isBool = computed(() => props.field.kind === 'bool' || props.flag.type === 'bool')

const text = computed({
  get: () => String(valueOf(props.values, props.flag) ?? ''),
  set: (v: string) => {
    // Vacío y sin valor por defecto: la opción desaparece del formulario guardado.
    if (v === '' && props.flag.default === '') delete props.values[props.flag.name]
    else props.values[props.flag.name] = v
  },
})

const checked = computed({
  get: () => {
    const v = valueOf(props.values, props.flag)
    return v === true || v === 'true'
  },
  set: (v: boolean) => {
    props.values[props.flag.name] = v
  },
})

const selectOptions = computed(() => {
  const opts = (props.field.options ?? []).map(([value, label]) => ({ value, label }))
  if (!opts.some((o) => o.value === text.value)) opts.push({ value: text.value, label: text.value })
  return opts
})

// Fichas: atajos que añaden o quitan un valor de la lista separada por comas.
const tokens = computed(() => text.value.split(',').map((s) => s.trim()).filter(Boolean))
function chipOn(v: string) {
  return tokens.value.some((t) => t.toLowerCase() === v.toLowerCase())
}
function toggleChip(v: string) {
  const t = [...tokens.value]
  const i = t.findIndex((x) => x.toLowerCase() === v.toLowerCase())
  if (i >= 0) t.splice(i, 1)
  else t.push(v)
  text.value = t.join(',')
}

async function browse() {
  const cur = text.value.trim()
  const f = props.field
  const p = await pickPath({
    mode: f.pick ?? 'file',
    ext: f.ext,
    suggest: f.suggest,
    start: cur ? (f.pick === 'dir' ? cur : dirOf(cur)) : '',
  })
  if (p) text.value = p
}
</script>

<template>
  <Switch v-if="isBool" v-model="checked" :label="field.label" :flag="`--${flag.name}`" :help="help" />

  <Field
    v-else
    :label="field.label"
    :flag="`--${flag.name}`"
    :for="id"
    :help="help"
    :changed="changed"
    :warn="field.kind === 'iface' ? store.interfacesHint : ''"
  >
    <Select v-if="field.kind === 'select'" :id="id" v-model="text" :options="selectOptions" />
    <template v-else>
      <div v-if="field.kind === 'chips'" class="flex flex-wrap gap-1.5" role="group" :aria-label="field.label">
        <button
          v-for="c in field.chips"
          :key="c.value"
          type="button"
          :title="c.code ? undefined : c.value"
          :aria-pressed="chipOn(c.value)"
          class="h-[26px] rounded-full border border-border bg-white px-2.5 text-[12.5px] text-epm-gray-600 transition-colors hover:border-epm-gray-400 hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-epm-forest aria-pressed:border-epm-forest aria-pressed:bg-epm-forest-50 aria-pressed:font-semibold aria-pressed:text-epm-forest-800"
          @click="toggleChip(c.value)"
        >
          <span v-if="c.code" class="mr-1 font-mono text-[11px]">{{ c.code }}</span>{{ c.label }}
        </button>
      </div>
      <div class="flex gap-1.5">
        <Input
          :id="id"
          v-model="text"
          :mono="field.mono || field.kind === 'path' || field.kind === 'iface'"
          :placeholder="field.placeholder"
          :list="field.kind === 'iface' ? 'ifaces' : undefined"
        />
        <Button v-if="field.kind === 'path'" @click="browse">
          <Folder v-if="field.pick === 'dir'" aria-hidden="true" /><File v-else aria-hidden="true" />
          Examinar
        </Button>
      </div>
    </template>
  </Field>
</template>
