<script lang="ts">
	import { page } from '$app/state';
	import type { Target } from '#lib/api.ts';
	import { Live } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import DatastoreForm from '#lib/settings/DatastoreForm.svelte';
	const id = page.params.id!;
	// Live for the token check, which finishes after a save; the form keeps what's typed
	const record = new Live<Target>(() => (id === 'new' ? null : `/targets/${id}`), ['target'], () => id);
</script>

<svelte:head><title>{id === 'new' ? 'Add datastore' : (record.data?.name ?? 'Datastore')} | FallBCK</title></svelte:head>
{#if id === 'new'}<DatastoreForm />
{:else}<Loading of={record}>{#snippet children(t)}<DatastoreForm current={t} />{/snippet}</Loading>{/if}
