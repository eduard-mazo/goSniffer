<script setup lang="ts">
import AppShell from '@/components/layout/AppShell.vue'
import { useAppStore } from '@/stores/app'

const store = useAppStore()
</script>

<template>
  <AppShell v-if="store.info" />
  <div v-else-if="store.bootError" class="mx-auto max-w-[460px] px-6 py-24 text-center">
    <template v-if="store.bootError.status === 401">
      <p class="text-[15px] font-semibold">Falta la clave de acceso</p>
      <p class="mt-1.5 text-[13px] text-epm-gray-500">Abra la dirección completa que mostró goSniffer al arrancar: incluye la clave (#token=…).</p>
    </template>
    <template v-else>
      <p class="text-[15px] font-semibold">No se pudo cargar goSniffer</p>
      <p class="mt-1.5 text-[13px] text-epm-gray-500">{{ store.bootError.message }}</p>
    </template>
  </div>
</template>
