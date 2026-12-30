<script lang="ts">
	import { page } from '$app/state';
	import { Live } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import { kinds } from '#lib/sources.ts';
	import type { KindName } from '#lib/sources/payload.ts';
	import SourceForm from '#lib/sources/SourceForm.svelte';

	const key = page.params.kind as KindName;
	const id = page.params.id!;
	const kind = kinds[key];
	// Loaded once: a change made elsewhere doesn't overwrite what's being edited
	const record = new Live<{ name: string }>(() => (id === 'new' ? null : `${kind.api}/${id}`), []);
</script>

<svelte:head><title>{id === 'new' ? `Add ${kind.item}` : (record.data?.name ?? kind.title)} | FallBCK</title></svelte:head>
{#if id === 'new'}<SourceForm kindName={key} />
{:else}
	<Loading of={record}>
		{#snippet children(r)}<SourceForm kindName={key} initial={r} />{/snippet}
	</Loading>
{/if}
