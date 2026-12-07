<script setup lang="ts">
import { computed } from 'vue'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'

// Mismo patrón que ROCIO (components/ui, estilo shadcn): variantes con cva.
// «outline» es el botón de la barra superior de ROCIO, el más usado aquí.
const buttonVariants = cva(
  'inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-md transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-epm-forest disabled:cursor-default disabled:opacity-55 [&_svg]:size-3.5 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        outline:
          'border border-border bg-white text-[13px] text-epm-gray-600 enabled:hover:border-epm-gray-400 enabled:hover:text-foreground aria-pressed:border-epm-gray-400 aria-pressed:bg-epm-gray-100 aria-pressed:text-foreground',
        primary: 'bg-epm-forest text-[14px] font-semibold text-white enabled:hover:bg-epm-forest-700 enabled:active:bg-epm-forest-800',
        stop: 'border border-warning-dot bg-white text-[13px] font-semibold text-warning enabled:hover:bg-warning-bg',
        danger: 'border border-border bg-white text-[13px] text-epm-gray-600 enabled:hover:border-destructive enabled:hover:text-destructive',
        ghost: 'text-[13px] text-epm-gray-600 enabled:hover:bg-epm-gray-100 enabled:hover:text-foreground',
      },
      size: {
        default: 'h-8 px-2.5',
        lg: 'h-9 px-4',
        icon: 'size-8',
      },
    },
    defaultVariants: { variant: 'outline', size: 'default' },
  },
)

type ButtonVariants = VariantProps<typeof buttonVariants>

interface Props {
  variant?: NonNullable<ButtonVariants['variant']>
  size?: NonNullable<ButtonVariants['size']>
  disabled?: boolean
  type?: 'button' | 'submit' | 'reset'
  class?: string
}

const props = withDefaults(defineProps<Props>(), { variant: 'outline', size: 'default', disabled: false, type: 'button' })
const classes = computed(() => cn(buttonVariants({ variant: props.variant, size: props.size }), props.class))
</script>

<template>
  <button :type="props.type" :disabled="props.disabled" :class="classes">
    <slot />
  </button>
</template>
