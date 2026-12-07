<script setup lang="ts">
import { cn } from '@/lib/utils'

// El panel de ROCIO (DataPanel): blanco, borde fino, cabecera con línea.
const props = defineProps<{ title?: string; class?: string }>()
</script>

<template>
  <section :class="cn('flex min-w-0 flex-col rounded-lg border border-border bg-white', props.class)">
    <div v-if="props.title || $slots.head" class="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-2 border-b border-border px-5 py-2.5">
      <h2 v-if="props.title" class="text-[15px] font-semibold">{{ props.title }}</h2>
      <slot name="head" />
    </div>
    <slot />
  </section>
</template>
