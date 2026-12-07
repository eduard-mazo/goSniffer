<script setup lang="ts">
import { computed } from 'vue'
import { cn } from '@/lib/utils'

// Como el Select de ROCIO: un select nativo (bien en Windows y con teclado)
// con la flecha dibujada.
interface Props {
  modelValue?: string | number
  options: { value: string | number; label: string }[]
  placeholder?: string
  disabled?: boolean
  class?: string
}

const props = withDefaults(defineProps<Props>(), { disabled: false })
const emit = defineEmits<{ 'update:modelValue': [value: string] }>()

const classes = computed(() =>
  cn(
    'h-[34px] w-full min-w-0 appearance-none rounded-md border border-input bg-white bg-[url("data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20width%3D%2712%27%20height%3D%2712%27%20viewBox%3D%270%200%2024%2024%27%20fill%3D%27none%27%20stroke%3D%27%236d6d6d%27%20stroke-width%3D%272%27%20stroke-linecap%3D%27round%27%20stroke-linejoin%3D%27round%27%3E%3Cpath%20d%3D%27m6%209%206%206%206-6%27%2F%3E%3C%2Fsvg%3E")] bg-[length:16px] bg-[right_8px_center] bg-no-repeat pr-8 pl-2.5 text-[14px] text-foreground transition-colors hover:border-epm-gray-300 focus:border-epm-forest focus:shadow-[0_0_0_3px_var(--color-epm-forest-50)] focus:outline-none disabled:cursor-not-allowed disabled:opacity-50',
    props.class,
  ),
)
</script>

<template>
  <select
    :value="props.modelValue"
    :disabled="props.disabled"
    :class="classes"
    @change="emit('update:modelValue', ($event.target as HTMLSelectElement).value)"
  >
    <option v-if="props.placeholder" value="">{{ props.placeholder }}</option>
    <option v-for="opt in props.options" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
  </select>
</template>
