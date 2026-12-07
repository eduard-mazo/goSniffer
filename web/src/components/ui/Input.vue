<script setup lang="ts">
import { computed } from 'vue'
import { cn } from '@/lib/utils'

interface Props {
  modelValue?: string
  type?: string
  placeholder?: string
  disabled?: boolean
  mono?: boolean
  list?: string
  invalid?: boolean
  class?: string
}

const props = withDefaults(defineProps<Props>(), { type: 'text', disabled: false, mono: false })
const emit = defineEmits<{ 'update:modelValue': [value: string] }>()

const classes = computed(() =>
  cn(
    'h-[34px] w-full min-w-0 rounded-md border border-input bg-white px-2.5 text-[14px] text-foreground transition-colors placeholder:text-epm-gray-400 hover:border-epm-gray-300 focus:border-epm-forest focus:shadow-[0_0_0_3px_var(--color-epm-forest-50)] focus:outline-none disabled:cursor-not-allowed disabled:opacity-50',
    props.mono && 'font-mono text-[12.5px]',
    props.invalid && 'border-warning-dot',
    props.class,
  ),
)
</script>

<template>
  <input
    :type="props.type"
    :value="props.modelValue"
    :placeholder="props.placeholder"
    :disabled="props.disabled"
    :list="props.list"
    :aria-invalid="props.invalid || undefined"
    :class="classes"
    autocomplete="off"
    spellcheck="false"
    @input="emit('update:modelValue', ($event.target as HTMLInputElement).value)"
  />
</template>
