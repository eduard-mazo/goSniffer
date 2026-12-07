<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { ArrowUp, File, Folder, X } from 'lucide-vue-next'
import Button from '@/components/ui/Button.vue'
import Input from '@/components/ui/Input.vue'
import Select from '@/components/ui/Select.vue'
import Switch from '@/components/ui/Switch.vue'
import { api } from '@/api/client'
import { pickRequest } from '@/composables/usePicker'
import { useAppStore } from '@/stores/app'
import { bytes, dateTimeFmt } from '@/lib/format'
import type { FileListing } from '@/types'

const store = useAppStore()
const dlg = ref<HTMLDialogElement>()
const listing = ref<FileListing | null>(null)
const pathText = ref('')
const error = ref('')
const selected = ref('')
const fileName = ref('')
const showAll = ref(false)

const req = computed(() => pickRequest.value)
const mode = computed(() => req.value?.mode ?? 'file')
const ext = computed(() => (req.value?.ext ?? []).map((x) => x.toLowerCase()))
const title = computed(() => ({ file: 'Elegir fichero', dir: 'Elegir carpeta', save: 'Dónde guardar' })[mode.value])

const entries = computed(() =>
  (listing.value?.entries ?? []).filter((e) => {
    if (e.dir) return true
    if (mode.value === 'dir') return false
    return showAll.value || !ext.value.length || ext.value.some((x) => e.name.toLowerCase().endsWith(x))
  }),
)

const result = computed(() => {
  const dir = listing.value?.dir ?? ''
  if (mode.value === 'file') return selected.value
  if (mode.value === 'dir') return dir
  return fileName.value.trim() ? store.joinPath(dir, fileName.value.trim()) : ''
})
const okLabel = computed(() => ({ file: 'Usar este fichero', dir: 'Usar esta carpeta', save: 'Usar esta ruta' })[mode.value])

async function load(dir: string) {
  error.value = ''
  try {
    listing.value = await api.get<FileListing>(`/api/files?dir=${encodeURIComponent(dir)}`)
    pathText.value = listing.value.dir
  } catch (e) {
    error.value = (e as Error).message
    pathText.value = dir
  }
}

function full(name: string) {
  return store.joinPath(listing.value?.dir ?? '', name)
}

function choose(name: string, isDir: boolean) {
  if (isDir) return void load(full(name))
  selected.value = full(name)
  if (mode.value === 'save') fileName.value = name
}

function finish(value: string | null) {
  const r = pickRequest.value
  pickRequest.value = null
  dlg.value?.close()
  r?.resolve(value)
}

watch(req, async (r) => {
  if (!r) return
  selected.value = ''
  showAll.value = false
  fileName.value = (r.suggest ?? '').split('/').pop() ?? ''
  listing.value = null
  await nextTick()
  if (!dlg.value?.open) dlg.value?.showModal()
  await load(r.start || store.settings.defaults.dataDir || '')
})

const root = computed({
  get: () => listing.value?.roots.find((r) => listing.value!.dir.toUpperCase().startsWith(r.toUpperCase())) ?? '',
  set: (v: string) => void load(v),
})
</script>

<template>
  <dialog
    ref="dlg"
    class="m-auto max-h-[min(640px,calc(100vh-64px))] w-[min(680px,calc(100vw-32px))] flex-col rounded-xl border border-border p-0 text-foreground shadow-[0_16px_48px_rgba(26,26,26,.18)] backdrop:bg-[rgba(26,26,26,.28)] open:flex"
    aria-labelledby="picker-title"
    @close="req && finish(null)"
  >
    <div class="flex items-center gap-2 border-b border-border px-4 py-3">
      <h2 id="picker-title" class="flex-1 text-[15px] font-semibold">{{ title }}</h2>
      <Button size="icon" title="Cerrar" @click="finish(null)"><X /><span class="sr-only">Cerrar</span></Button>
    </div>

    <form class="flex gap-1.5 border-b border-epm-gray-100 px-4 py-2.5" @submit.prevent="load(pathText)">
      <Select
        v-if="(listing?.roots.length ?? 0) > 1"
        v-model="root"
        class="w-auto"
        aria-label="Unidad"
        :options="listing!.roots.map((r) => ({ value: r, label: r }))"
      />
      <Input v-model="pathText" mono aria-label="Carpeta" />
      <Button type="submit">Abrir</Button>
    </form>

    <p v-if="error" class="px-4 py-3 text-[13px] font-semibold text-warning">{{ error }}</p>

    <ul class="min-h-[200px] flex-1 overflow-auto py-1" role="listbox" aria-label="Contenido de la carpeta">
      <li v-if="listing?.parent">
        <button type="button" class="flex w-full items-center gap-2.5 px-4 py-1.5 text-left text-[13px] hover:bg-epm-forest-50 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-epm-forest" @click="load(listing!.parent)">
          <ArrowUp :size="15" class="text-epm-forest" aria-hidden="true" />
          <span>Carpeta superior</span>
        </button>
      </li>
      <li v-for="e in entries" :key="e.name">
        <button
          type="button"
          role="option"
          :aria-selected="!e.dir && full(e.name) === selected"
          class="flex w-full items-center gap-2.5 px-4 py-1.5 text-left text-[13px] hover:bg-epm-forest-50 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-epm-forest aria-selected:bg-epm-forest-50"
          @click="choose(e.name, e.dir)"
          @dblclick="!e.dir && mode === 'file' && finish(full(e.name))"
        >
          <component :is="e.dir ? Folder : File" :size="15" class="shrink-0" :class="e.dir ? 'text-epm-forest' : 'text-epm-gray-400'" aria-hidden="true" />
          <span class="min-w-0 flex-1 truncate">{{ e.name }}</span>
          <span v-if="!e.dir" class="font-mono text-[11px] whitespace-nowrap text-epm-gray-400">{{ bytes(e.size) }}  {{ dateTimeFmt.format(new Date(e.mod)) }}</span>
        </button>
      </li>
      <li v-if="listing && !entries.length" class="px-4 py-5 text-[13px] text-epm-gray-500">
        {{ ext.length && !showAll && mode !== 'dir' ? `No hay ficheros ${req?.ext?.join(', ')} en esta carpeta.` : 'Carpeta vacía.' }}
      </li>
    </ul>

    <div v-if="mode === 'save'" class="flex items-center gap-2 border-t border-epm-gray-100 px-4 py-2.5">
      <label for="picker-name" class="text-[13px] font-semibold text-epm-gray-700">Nombre</label>
      <Input id="picker-name" v-model="fileName" mono />
    </div>

    <div class="flex items-center gap-2 border-t border-border px-4 py-3">
      <Switch v-if="ext.length && mode !== 'dir'" v-model="showAll" label="Mostrar todos" />
      <span class="min-w-0 flex-1 truncate font-mono text-[12px] text-epm-gray-600">
        {{ mode === 'file' ? selected || 'Elija un fichero de la lista' : result }}
      </span>
      <Button @click="finish(null)">Cancelar</Button>
      <Button variant="primary" size="lg" :disabled="!result" @click="finish(result)">{{ okLabel }}</Button>
    </div>
  </dialog>
</template>
