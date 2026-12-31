<template>
  <div class="pagination">
    <span class="muted">共 {{ total }} 条</span>
    <button :disabled="page <= 1" @click="$emit('update:page', page - 1)">上一页</button>
    <span>第 {{ page }} / {{ totalPages }} 页</span>
    <button :disabled="page >= totalPages" @click="$emit('update:page', page + 1)">下一页</button>
    <select :value="pageSize" @change="$emit('update:pageSize', Number(($event.target as HTMLSelectElement).value))" style="width: auto">
      <option v-for="n in [10, 20, 50, 100]" :key="n" :value="n">{{ n }} 条/页</option>
    </select>
  </div>
</template>
<script setup lang="ts">
import { computed } from 'vue'
const props = defineProps<{ page: number; pageSize: number; total: number }>()
defineEmits<{
  (e: 'update:page', value: number): void
  (e: 'update:pageSize', value: number): void
}>()
const totalPages = computed(() => Math.max(1, Math.ceil(props.total / props.pageSize)))
</script>
