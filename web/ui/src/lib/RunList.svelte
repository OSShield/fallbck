<!-- The runs matching a filter, with status toggles and paging, both kept in the URL -->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import type { Run, RunStats } from './api';
	import { Live } from './live.svelte';
	import Loading from './Loading.svelte';
	import RunRow from './RunRow.svelte';

	// filter: query parameters of GET /runs; null while they aren't known yet
	let { filter, job = true, filters, empty }: { filter: string | null; job?: boolean; filters?: Snippet; empty?: Snippet } = $props();

	const groups: [string, string, string][] = [
		['', 'All', ''],
		['succeeded', 'Succeeded', 'completed'],
		['failed', 'Failed', 'failed,partial'],
		['running', 'Running', 'pending,running,cancelling']
	];
	const size = 50;
	const status = $derived(page.url.searchParams.get('status') ?? '');
	const before = $derived(page.url.searchParams.get('before') ?? '');
	const statuses = $derived(groups.find((g) => g[0] === status)?.[2] ?? '');

	const runs = new Live<Run[]>(
		() => filter === null ? null : `/runs?limit=${size}&${filter}${statuses && `&status=${statuses}`}${before && `&before=${encodeURIComponent(before)}`}`,
		['run', 'progress']
	);
	const stats = new Live<RunStats>(() => (filter === null ? null : `/runs/stats?days=1&${filter}`), ['run']);
	const count = (list: string) =>
		Object.entries(stats.data?.by_status ?? {}).reduce((n, [s, c]) => (!list || list.split(',').includes(s) ? n + c : n), 0);

	function link(set: Record<string, string>) {
		const q = new URLSearchParams(page.url.search);
		for (const [k, v] of Object.entries(set)) v ? q.set(k, v) : q.delete(k);
		return '?' + q;
	}
</script>

<section class="fb-frame" aria-label="Runs">
	<div class="fb-list__bar">
		<div class="fb-filters" role="group" aria-label="Status">
			{#each groups as [key, label, list] (key)}
				<button type="button" class="fb-filter" aria-pressed={status === key} onclick={() => goto(link({ status: key, before: '' }), { reset: false })}>
					{label} <span class="fb-counter">{count(list)}</span>
				</button>
			{/each}
		</div>
		{@render filters?.()}
	</div>
	<div class="fb-list__cols" aria-hidden="true">
		<span style:width="32px"></span><span class="grow">Run</span>
		<span style:width="160px">Data scanned · new</span><span class="right" style:width="80px">Duration</span><span class="right" style:width="90px">Started</span>
	</div>
	<Loading of={runs}>
		{#snippet children(list)}
			<ul class="rows">
				{#each list as run (run.id)}<RunRow {run} {job} wide />{/each}
			</ul>
			{#if !list.length}
				<div class="pad">
					<div class="fb-empty">
						{#if empty && !before && !status}{@render empty()}{:else}<strong>No runs here</strong>
							{#if before || status}<a class="fb-btn" href={link({ status: '', before: '' })}>Show all runs</a>{/if}{/if}
					</div>
				</div>
			{/if}
			<div class="fb-list__foot">
				<span>{#if before}<a class="fb-link" href={link({ before: '' })}>← Newest runs</a>{:else}Showing {list.length} of {count(statuses)}{/if}</span>
				{#if list.length === size}<a class="fb-link" href={link({ before: String(list[size - 1].number) })}>Older runs →</a>{/if}
			</div>
		{/snippet}
	</Loading>
</section>
