<!-- A checkbox with a description; children show below it while it's ticked -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	let { checked = $bindable(), label, desc = '', disabled = false, children }: {
		checked: boolean; label: string; desc?: string; disabled?: boolean; children?: Snippet;
	} = $props();
</script>

<label class="fb-check">
	<input type="checkbox" bind:checked {disabled} />
	<span>{#if children}<strong>{label}</strong>{:else}{label}{/if}{#if desc}<span class="fb-check__desc">{desc}</span>{/if}</span>
</label>
{#if checked && children}<div class="fb-reveal">{@render children()}</div>{/if}
