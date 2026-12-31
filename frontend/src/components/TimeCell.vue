<template>
  <span :title="value || ''">{{ display }}</span>
</template>
<script setup lang="ts">
import { computed } from 'vue'
import { formatUTC } from '../types'
const props = defineProps<{ value?: string | null }>()
const display = computed(() => formatUTC(props.value))
</script>
