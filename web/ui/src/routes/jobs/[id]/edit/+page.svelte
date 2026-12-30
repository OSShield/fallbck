<script lang="ts">
	import { page } from '$app/state';
	import type { Job } from '#lib/api.ts';
	import JobForm from '#lib/jobform/JobForm.svelte';
	import { Live, lists } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	const id = $derived(page.params.id!);
	// Loaded once: a change made elsewhere doesn't overwrite what's being edited
	const job = new Live<Job>(() => `/jobs/${id}`, []);
</script>

<svelte:head><title>Edit {job.data?.name ?? 'job'} | FallBCK</title></svelte:head>
<Loading of={job}>
	{#snippet children(j)}
		<div class="head detail"><h1><a class="fb-link" href="/ui/jobs">Jobs</a> / <a class="fb-link" href="/ui/jobs/{j.id}">{j.name}</a> / <strong>Edit</strong></h1></div>
		<Loading of={lists.agents}>
			{#snippet children()}{#key j.id}<JobForm initial={j} />{/key}{/snippet}
		</Loading>
	{/snippet}
</Loading>
