<script lang="ts">
	import { page } from '$app/state';
	import JobForm from '#lib/jobform/JobForm.svelte';
	import { lists } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	const q = page.url.searchParams;
</script>

<svelte:head><title>New backup job | FallBCK</title></svelte:head>
<div class="head"><div><h1 class="fb-display">Create a new backup job</h1><p>A job runs on one agent and writes PXAR archives to a datastore on Proxmox Backup Server. Required fields are marked with an asterisk (*).</p></div></div>
<Loading of={lists.agents}>
	{#snippet children()}<JobForm initial={{ agent_id: q.get('agent') ?? undefined, job_type: q.get('type') ?? undefined }} />{/snippet}
</Loading>
