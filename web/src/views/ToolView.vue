<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import ToolForm from '@/components/form/ToolForm.vue'
import RunConsole from '@/components/output/RunConsole.vue'
import { toolById } from '@/lib/tools'
import { useAppStore } from '@/stores/app'

// IEC 104, Modbus y Grabación: la consola ocupa la pantalla; las opciones
// son un panel a la derecha que se pliega al empezar.
const route = useRoute()
const store = useAppStore()

const tool = computed(() => toolById[route.params.tool as string])
const cmd = computed(() => store.commands[tool.value.path])
// La ejecución pedida (?run=) o, si no, la última de esta herramienta.
const runId = computed(() => (route.query.run as string | undefined) || store.runs.find((r) => r.tool === tool.value.id)?.id || null)

// Abierto por defecto mientras no haya nada que ver.
const key = computed(() => `panel.${tool.value.id}`)
const optionsOpen = computed({
  get: () => store.settings.open[key.value] ?? !runId.value,
  set: (v: boolean) => (store.settings.open[key.value] = v),
})
</script>

<template>
  <div v-if="cmd" class="flex flex-col lg:h-full lg:flex-row">
    <RunConsole
      :key="tool.id"
      :tool="tool"
      :cmd="cmd"
      :run-id="runId"
      :options-open="optionsOpen"
      class="lg:flex-1"
      @toggle-options="optionsOpen = !optionsOpen"
      @open-options="optionsOpen = true"
    />
    <ToolForm
      v-if="optionsOpen"
      :key="tool.id"
      :tool="tool"
      :cmd="cmd"
      class="border-border max-lg:order-first max-lg:border-b lg:w-[400px] lg:shrink-0 lg:border-l 2xl:w-[440px]"
      @close="optionsOpen = false"
      @started="optionsOpen = false"
    />
  </div>
</template>
