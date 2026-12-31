<template>
  <span class="badge" :class="level">{{ label }}</span>
</template>
<script setup lang="ts">
import { computed } from 'vue'
const props = defineProps<{ level: string }>()
const label = computed(() => ({ low: '低风险', medium: '中风险', high: '高风险' } as Record<string, string>)[props.level] || props.level)
</script>
