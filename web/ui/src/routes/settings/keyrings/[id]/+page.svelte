<script lang="ts">
	import { page } from '$app/state';
	import { Live } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import RingForm, { type Ring } from '#lib/settings/RingForm.svelte';
	const id = page.params.id!;
	// Loaded once: a change made elsewhere doesn't overwrite what's being edited
	const ring = new Live<Ring>(() => (id === 'new' ? null : `/keyrings/${id}`), []);
</script>

<svelte:head><title>{id === 'new' ? 'Add key ring' : (ring.data?.name ?? 'Key ring')} | FallBCK</title></svelte:head>
{#if id === 'new'}<RingForm />
{:else}<Loading of={ring}>{#snippet children(r)}<RingForm initial={r} />{/snippet}</Loading>{/if}
