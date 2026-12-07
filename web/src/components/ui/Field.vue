<script setup lang="ts">
import { computed } from 'vue'

// Etiqueta y control. La ayuda y la opción de la CLI van en la descripción
// emergente de la etiqueta: el formulario queda limpio y siguen a mano.
const props = defineProps<{ label: string; flag?: string; help?: string; warn?: string; for?: string; changed?: boolean }>()
const tip = computed(() => [props.help, props.flag].filter(Boolean).join('\n'))
</script>

<template>
  <div class="flex min-w-0 flex-col gap-1">
    <label :for="props.for" :title="tip || undefined" class="flex items-center gap-1.5 text-[13px] font-semibold text-epm-gray-700">
      {{ props.label }}
      <span v-if="props.changed" class="size-1.5 rounded-full bg-epm-forest" aria-label="cambiado" />
    </label>
    <slot />
    <p v-if="props.warn" class="text-[12px] leading-snug font-semibold text-warning">{{ props.warn }}</p>
  </div>
</template>
