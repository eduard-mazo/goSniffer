<script setup lang="ts">
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { File, Folder, Trash2 } from 'lucide-vue-next'
import Button from '@/components/ui/Button.vue'
import Field from '@/components/ui/Field.vue'
import Input from '@/components/ui/Input.vue'
import Panel from '@/components/ui/Panel.vue'
import Select from '@/components/ui/Select.vue'
import Switch from '@/components/ui/Switch.vue'
import { useAppStore } from '@/stores/app'
import { buildArgs, commandLine, toolById } from '@/lib/tools'
import { dirOf, pickPath } from '@/composables/usePicker'
import { clone } from '@/lib/utils'
import type { Preset } from '@/types'

const store = useAppStore()
const router = useRouter()
const s = store.settings

const saved = computed(() => ({
  idle: 'Los cambios se guardan solos.',
  saving: 'Guardando…',
  saved: 'Cambios guardados.',
  error: 'No se pudieron guardar los cambios.',
})[store.saveState])

async function browse(key: 'signals' | 'dataDir', mode: 'file' | 'dir') {
  const cur = s.defaults[key]
  const p = await pickPath({ mode, ext: mode === 'file' ? ['.csv'] : undefined, start: cur ? (mode === 'dir' ? cur : dirOf(cur)) : '' })
  if (p) s.defaults[key] = p
}

const presets = computed(() =>
  s.presets
    .filter((p) => toolById[p.tool])
    .map((p) => {
      const tool = toolById[p.tool]
      return { p, tool, line: commandLine(store.info!.exe, buildArgs(tool, store.commands[tool.path], p.values)) }
    }),
)

function open(p: Preset) {
  s.forms[p.tool] = clone(p.values)
  void router.push(`/${p.tool}`)
}

function remove(p: Preset) {
  if (!confirm(`¿Borrar el preajuste «${p.name}»?`)) return
  s.presets = s.presets.filter((x) => x !== p)
}
</script>

<template>
  <div class="flex flex-col gap-3 p-4 lg:px-6 lg:py-4">
    <header>
      <h1 class="text-[22px] leading-tight font-bold">Ajustes</h1>
      <p class="mt-0.5 text-[13px]" :class="store.saveState === 'error' ? 'font-semibold text-warning' : 'text-epm-gray-500'" role="status">{{ saved }}</p>
    </header>

    <div class="flex max-w-[880px] flex-col gap-3">
      <Panel title="Valores por defecto">
        <div class="grid gap-3.5 px-5 py-4 md:grid-cols-2">
          <Field label="Interfaz" for="set-iface" help="La que aparece al abrir un formulario nuevo o restablecerlo.">
            <Input id="set-iface" v-model="s.defaults.iface" mono list="ifaces" placeholder="Ethernet 2" />
          </Field>
          <Field label="Mapa de señales" for="set-signals" help="Nombres, unidades y escalado para IEC 104 y Modbus.">
            <div class="flex gap-1.5">
              <Input id="set-signals" v-model="s.defaults.signals" mono />
              <Button @click="browse('signals', 'file')"><File aria-hidden="true" />Examinar</Button>
            </div>
          </Field>
          <Field label="Carpeta de datos" for="set-data" help="Donde se abre el selector de ficheros cuando el campo está vacío.">
            <div class="flex gap-1.5">
              <Input id="set-data" v-model="s.defaults.dataDir" mono :placeholder="store.info?.workdir" />
              <Button @click="browse('dataDir', 'dir')"><Folder aria-hidden="true" />Examinar</Button>
            </div>
          </Field>
        </div>
      </Panel>

      <Panel title="Consola">
        <div class="grid gap-3.5 px-5 py-4 md:grid-cols-2">
          <Field label="Tamaño de letra" for="set-size">
            <Select
              id="set-size"
              v-model="s.console.size"
              :options="[{ value: 'small', label: 'Pequeña' }, { value: 'normal', label: 'Normal' }, { value: 'large', label: 'Grande' }]"
            />
          </Field>
          <Field label="Registros en pantalla" for="set-max" help="Con más, el navegador va más lento en capturas largas. La descarga incluye lo que hay en pantalla.">
            <Select
              id="set-max"
              :model-value="s.console.max"
              :options="[{ value: 2000, label: '2 000' }, { value: 5000, label: '5 000' }, { value: 20000, label: '20 000' }]"
              @update:model-value="s.console.max = Number($event)"
            />
          </Field>
          <Switch v-model="s.console.follow" label="Seguir la salida" help="Bajar solo con cada trama nueva, salvo si ha subido para leer." />
          <Switch v-model="s.console.wrap" label="Ajustar líneas largas" help="Sin esto, las líneas largas se leen desplazando a la derecha." />
        </div>
      </Panel>

      <Panel title="Preajustes">
        <p v-if="!presets.length" class="p-5 text-[13px] text-epm-gray-500">
          Sin preajustes. Se guardan con el marcador del panel Opciones.
        </p>
        <ul>
          <li v-for="{ p, tool, line } in presets" :key="p.id" class="flex items-center gap-3 border-t border-epm-gray-100 px-5 py-2.5 first:border-t-0">
            <div class="min-w-0 flex-1">
              <p class="text-[14px] font-semibold">{{ p.name }}<span class="font-normal text-epm-gray-500">, {{ tool.name }}</span></p>
              <p class="truncate font-mono text-[12px] text-epm-gray-500" :title="line">{{ line }}</p>
            </div>
            <Button @click="open(p)">Abrir</Button>
            <Button variant="danger" size="icon" :title="`Borrar ${p.name}`" @click="remove(p)"><Trash2 /><span class="sr-only">Borrar {{ p.name }}</span></Button>
          </li>
        </ul>
      </Panel>

      <Panel title="Protección del equipo">
        <div class="px-5 py-4 text-[13px]">
          <p v-if="store.health" class="mb-2.5 font-semibold" :class="store.health.state === 'ok' ? 'text-epm-forest-800' : 'text-warning'">
            {{ store.health.state === 'ok' ? 'Todo en orden.' : store.health.reason }}
          </p>
          <ul class="flex flex-col gap-1 text-epm-gray-700">
            <li v-for="l in store.health?.limits ?? []" :key="l">{{ l }}</li>
          </ul>
          <p class="mt-2.5 text-[12px] text-epm-gray-500">
            Si se pasa de un límite, goSniffer detiene la captura y cierra los ficheros. Se cambian al arrancar:
            <span class="font-mono">ui --max-mem 2GB --max-cpu 0</span>.
          </p>
        </div>
      </Panel>

      <Panel title="Dónde se guarda">
        <div class="flex flex-col gap-2 px-5 py-4 text-[13px]">
          <p>Ajustes de este usuario: <span class="font-mono text-[12px]">{{ store.info?.settings }}</span></p>
          <p>Las rutas relativas de los comandos se resuelven desde <span class="font-mono text-[12px]">{{ store.info?.workdir }}</span>.</p>
        </div>
      </Panel>
    </div>
  </div>
</template>
