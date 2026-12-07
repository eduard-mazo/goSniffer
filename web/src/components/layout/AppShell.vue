<script setup lang="ts">
import { onMounted, onUnmounted } from 'vue'
import { RouterView } from 'vue-router'
import AppTopbar from './AppTopbar.vue'
import AppSidebar from './AppSidebar.vue'
import FilePicker from '@/components/form/FilePicker.vue'
import { useAppStore } from '@/stores/app'
import { toastState } from '@/composables/useToast'

// Todas las páginas comparten las ejecuciones y el estado del equipo: se
// consultan aquí cada 2 s.
const store = useAppStore()
let poll: ReturnType<typeof setInterval> | undefined

onMounted(() => {
  void store.pollRuns()
  poll = setInterval(() => void store.pollRuns(), 2000)
})
onUnmounted(() => clearInterval(poll))
</script>

<template>
  <!-- Desde lg la ventana no se desplaza: la barra lateral y la página lo
       hacen cada una por su cuenta bajo la barra superior fija. -->
  <div class="flex min-h-screen flex-col bg-epm-gray-50 lg:h-screen lg:min-h-0">
    <AppTopbar />
    <!-- Sin conexión, o la protección del equipo detuvo lo que estaba en marcha -->
    <p v-if="store.offline" class="border-b border-warning-dot bg-warning-bg px-5 py-2 text-[13px] font-semibold text-warning" role="alert">
      Sin conexión con goSniffer. Se reintenta cada 2 s; si se cerró la consola de «ui», ábrala de nuevo.
    </p>
    <p v-else-if="store.health?.state === 'stop'" class="border-b border-warning-dot bg-warning-bg px-5 py-2 text-[13px] text-epm-gray-700" role="alert">
      <strong class="text-warning">Equipo protegido:</strong> {{ store.health.reason }}. Se detuvo lo que estaba en marcha y no se puede lanzar nada hasta que se recupere.
    </p>
    <div class="flex min-h-0 flex-1 flex-col lg:flex-row">
      <AppSidebar />
      <main class="min-w-0 flex-1 lg:overflow-y-auto">
        <RouterView />
      </main>
    </div>
  </div>

  <!-- Sugerencias para los campos de interfaz -->
  <datalist id="ifaces">
    <option
      v-for="i in store.interfaces ?? []"
      :key="i.name"
      :value="i.friendly || i.name"
      :label="[i.description, (i.addresses ?? []).join(', ')].filter(Boolean).join(', ')"
    />
  </datalist>
  <FilePicker />
  <div
    v-if="toastState.visible"
    class="fixed bottom-6 left-1/2 z-[100] max-w-[calc(100vw-32px)] -translate-x-1/2 rounded-lg px-4 py-2.5 text-[13px] text-white shadow-[0_6px_20px_rgba(26,26,26,.2)]"
    :class="toastState.warn ? 'bg-[#5a3f00]' : 'bg-epm-forest-900'"
    role="status"
    aria-live="polite"
  >
    {{ toastState.text }}
  </div>
</template>
