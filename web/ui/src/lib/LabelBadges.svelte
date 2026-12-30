<script lang="ts">
	import Badge from './Badge.svelte';
	import { labelText, type Labels } from './format';
	let { labels }: { labels: Labels } = $props();
</script>

{#each Object.entries(labels ?? {}) as l (l[0])}<Badge look="label" kind="Label" text={labelText(l)} />{/each}
