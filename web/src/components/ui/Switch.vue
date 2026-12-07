<script setup lang="ts">
import { computed } from 'vue'

// Casilla con aspecto de interruptor. La ayuda va en la descripción emergente.
interface Props {
  modelValue: boolean
  label: string
  flag?: string
  help?: string
  disabled?: boolean
}

const props = defineProps<Props>()
const emit = defineEmits<{ 'update:modelValue': [value: boolean] }>()
const tip = computed(() => [props.help, props.flag].filter(Boolean).join('\n'))
</script>

<template>
  <label class="flex cursor-pointer items-center gap-2.5" :title="tip || undefined">
    <input
      type="checkbox"
      :checked="props.modelValue"
      :disabled="props.disabled"
      class="relative h-[18px] w-[30px] shrink-0 cursor-pointer appearance-none rounded-full bg-epm-gray-300 transition-colors after:absolute after:top-0.5 after:left-0.5 after:size-3.5 after:rounded-full after:bg-white after:transition-transform after:content-[''] checked:bg-epm-forest checked:after:translate-x-3 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-epm-forest"
      @change="emit('update:modelValue', ($event.target as HTMLInputElement).checked)"
    />
    <span class="text-[13px] font-semibold text-epm-gray-700">{{ props.label }}</span>
  </label>
</template>
