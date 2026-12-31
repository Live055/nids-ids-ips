<template>
  <span class="badge" :class="mode">{{ mode === 'real' ? '真实下发 · real' : '模拟模式 · simulated' }}</span>
</template>
<script setup lang="ts">
defineProps<{ mode: string }>()
</script>
