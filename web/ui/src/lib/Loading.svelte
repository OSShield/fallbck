<!-- A live value: its content, an error box, or placeholder rows when it takes a while -->
<script lang="ts" generics="T">
	import type { Snippet } from 'svelte';
	import ErrorBox from './ErrorBox.svelte';
	import type { Live } from './live.svelte';
	let { of, children }: { of: Live<T>; children: Snippet<[T]> } = $props();
</script>

{#if of.data !== undefined}
	{@render children(of.data)}
{:else if of.error}
	<div class="pad"><ErrorBox error={of.error} retry={of.reload} /></div>
{:else}
	<div class="skeleton" aria-busy="true" aria-label="Loading">
		{#each [60, 80, 45, 70] as w}<div class="fb-skel" style:width="{w}%"></div>{/each}
	</div>
{/if}
