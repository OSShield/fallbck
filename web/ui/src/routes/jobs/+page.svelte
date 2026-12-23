<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { can, jobTypes, type Job } from '#lib/api.ts';
	import { hasLabel, parseQuery, qualifier, withQualifier } from '#lib/format.ts';
	import Icon from '#lib/Icon.svelte';
	import JobRow from '#lib/JobRow.svelte';
	import { lists } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import Select from '#lib/Select.svelte';

	const q = $derived(page.url.searchParams.get('q') ?? 'is:active');
	const setQuery = (v: string) => goto('?q=' + encodeURIComponent(v), { replace: true, reset: false });

	const failing = (j: Job) => !!j.last_run && ['failed', 'partial'].includes(j.last_run.status);
	const is: Record<string, (j: Job) => boolean> = {
		active: (j) => j.enabled,
		disabled: (j) => !j.enabled,
		failing,
		healthy: (j) => j.last_run?.status === 'completed',
		running: (j) => !!j.last_run && ['pending', 'running', 'cancelling'].includes(j.last_run.status),
		new: (j) => !j.last_run
	};
	const qualifiers: Record<string, (j: Job, v: string) => boolean> = {
		is: (j, v) => is[v]?.(j) ?? false,
		type: (j, v) => j.job_type === v || jobTypes[j.job_type]?.toLowerCase() === v.toLowerCase(),
		agent: (j, v) => j.agent_name === v || j.agent_id === v,
		datastore: (j, v) => j.target_name === v || j.target_id === v,
		label: (j, v) => hasLabel(j.labels, v),
		last: (j, v) => is[v]?.(j) ?? false
	};
	const shown = $derived.by(() => {
		const want = parseQuery(q);
		const jobs = (lists.jobs.data ?? []).filter((j) =>
			want.every(([k, v]) => (k ? (qualifiers[k]?.(j, v) ?? false) : `${j.name} ${j.source ?? ''}`.toLowerCase().includes(v.toLowerCase())))
		);
		const by: Record<string, (a: Job, b: Job) => number> = {
			'': (a, b) => Number(failing(b)) - Number(failing(a)) || a.name.localeCompare(b.name),
			name: (a, b) => a.name.localeCompare(b.name),
			last: (a, b) => (b.last_run?.at ?? '').localeCompare(a.last_run?.at ?? ''),
			next: (a, b) => (a.next_run_at ?? '9').localeCompare(b.next_run_at ?? '9')
		};
		return jobs.sort(by[sort] ?? by['']);
	});
	let sort = $state('');
	const count = (f: (j: Job) => boolean) => (lists.jobs.data ?? []).filter(f).length;
	const unique = (f: (j: Job) => string | undefined) => [...new Set((lists.jobs.data ?? []).map(f).filter((v) => v !== undefined))].sort();
	const pick = (key: string) => (v: string) => setQuery(withQualifier(q, key, v));
</script>

<svelte:head><title>Backup jobs | FallBCK</title></svelte:head>
<div class="head"><h1 class="fb-display">Backup jobs</h1></div>
<div>
	<div class="toolbar">
		<label class="query">
			<Icon name="search" />
			<input type="search" value={q} oninput={(e) => setQuery(e.currentTarget.value)} aria-label="Filter jobs" placeholder="Search or filter, e.g. is:failing" />
		</label>
		{#if can('jobs:write')}<a class="fb-btn fb-btn--primary" href="/ui/jobs/new">New backup job</a>{/if}
	</div>
	<p class="hints">Try {#each ['type:database', 'is:failing', 'label:prod'] as h (h)}<button type="button" onclick={() => setQuery(h)}>{h}</button>{/each}</p>
</div>

<section class="fb-frame" aria-label="Jobs">
	<div class="fb-list__bar">
		<div class="fb-filters" role="group" aria-label="State">
			{#each [['active', 'Active', is.active], ['disabled', 'Disabled', is.disabled], ['', 'All', () => true]] as const as [key, label, f] (key)}
				<button type="button" class="fb-filter" aria-pressed={qualifier(q, 'is') === key} onclick={() => setQuery(withQualifier(q, 'is', key))}>{count(f)} {label}</button>
			{/each}
		</div>
		<div class="picks">
			<Select label="Type" value={qualifier(q, 'type')} options={unique((j) => j.job_type).map((t) => [t, jobTypes[t] ?? t])} onchange={pick('type')} />
			<Select label="Agent" value={qualifier(q, 'agent')} options={unique((j) => j.agent_name)} onchange={pick('agent')} />
			<Select label="Datastore" value={qualifier(q, 'datastore')} options={unique((j) => j.target_name)} onchange={pick('datastore')} />
			<Select label="Last run" value={qualifier(q, 'last')} options={[['failing', 'Failed or partial'], ['healthy', 'Succeeded'], ['running', 'Running'], ['new', 'Never ran']]} onchange={pick('last')} />
			<Select label="Sort" value={sort} options={[['name', 'Name'], ['last', 'Last run'], ['next', 'Next run']]} onchange={(v) => (sort = v)} />
		</div>
	</div>
	<div class="fb-list__cols" aria-hidden="true">
		<span style:width="32px"></span><span class="grow">Job</span><span style:width="130px">Type</span><span style:width="130px">Labels</span>
		<span style:width="150px">Schedule</span><span class="right" style:width="100px">Last run</span><span style:width="28px"></span>
	</div>
	<Loading of={lists.jobs}>
		{#snippet children(all)}
			<ul class="rows">{#each shown as job (job.id)}<JobRow {job} />{/each}</ul>
			{#if !all.length}
				<div class="pad"><div class="fb-empty"><strong>No backup jobs yet</strong><span class="fb-muted">A job says what to back up on an agent, where it goes and when.</span>
					{#if can('jobs:write')}<a class="fb-btn fb-btn--primary" href="/ui/jobs/new">New backup job</a>{/if}</div></div>
			{:else if !shown.length}
				<div class="pad"><div class="fb-empty"><strong>No jobs match <code>{q}</code></strong><button type="button" class="fb-btn" onclick={() => setQuery('')}>Clear filters</button></div></div>
			{/if}
			<div class="fb-list__foot"><span>Showing {shown.length} of {all.length}</span></div>
		{/snippet}
	</Loading>
</section>
