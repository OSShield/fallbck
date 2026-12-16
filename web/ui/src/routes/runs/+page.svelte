<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import type { RunStats } from '#lib/api.ts';
	import { parseQuery, qualifier, withQualifier } from '#lib/format.ts';
	import Icon from '#lib/Icon.svelte';
	import { Live, lists } from '#lib/live.svelte.ts';
	import RunList from '#lib/RunList.svelte';
	import Select from '#lib/Select.svelte';

	const q = $derived(page.url.searchParams.get('q') ?? '');
	const setQuery = (v: string) => goto(v ? '?q=' + encodeURIComponent(v) : '?', { reset: false });

	// Names in the search box, ids in the API. A name two objects share is listed by id.
	const named = $derived({
		job: (lists.jobs.data ?? []).map((x) => ({ id: x.id, name: x.name })),
		agent: (lists.agents.data ?? []).map((x) => ({ id: x.id, name: x.hostname })),
		datastore: (lists.targets.data ?? []).map((x) => ({ id: x.id, name: x.name }))
	});
	const options = (key: keyof typeof named) =>
		named[key].map((x): [string, string] => [named[key].filter((y) => y.name === x.name).length > 1 ? x.id : x.name, x.name]);
	const params = { job: 'job_id', agent: 'agent_id', datastore: 'target_id' };
	const listOf = { job: lists.jobs, agent: lists.agents, datastore: lists.targets };

	const parsed = $derived.by((): { filter: string | null; problem?: string } => {
		const out = new URLSearchParams();
		for (const [key, value] of parseQuery(q)) {
			if (key in params) {
				const k = key as keyof typeof params;
				if (!listOf[k].data && !listOf[k].error) return { filter: null }; // still loading
				const hit = named[k].find((x) => x.name === value || x.id === value);
				if (!hit) return { filter: null, problem: `There's no ${k} called “${value}”` };
				out.set(params[k], hit.id);
			} else if (key === 'trigger') out.set('trigger', value === 'scheduled' ? 'schedule' : value);
			else if (!key && /^#?\d+$/.test(value)) out.set('before', String(Number(value.replace('#', '')) + 1));
			else return { filter: null, problem: `“${key ? key + ':' : ''}${value}” isn't something runs can be searched by. Try a run number, job:, agent:, datastore: or trigger:` };
		}
		return { filter: out.toString() };
	});
	const day = new Live<RunStats>(() => '/runs/stats?days=1', ['run']);
	const today = $derived.by(() => {
		const s = day.data?.last_24h ?? {};
		const ok = s.completed ?? 0;
		return { ok, total: ok + (s.failed ?? 0) + (s.partial ?? 0), running: s.running ?? 0 };
	});
</script>

<svelte:head><title>Runs | FallBCK</title></svelte:head>
<div class="head">
	<div>
		<h1 class="fb-display">Runs</h1>
		<p>{#if day.data}Last 24 hours: {today.ok} of {today.total} runs succeeded{#if today.running}, {today.running} running now{/if}.{:else}&nbsp;{/if}</p>
	</div>
	<form class="query" role="search" onsubmit={(e) => { e.preventDefault(); setQuery(new FormData(e.currentTarget).get('q') as string); }}>
		<Icon name="search" />
		<input name="q" type="search" value={q} aria-label="Search runs" placeholder="Search runs  job:postgres-prod agent:db-01" />
	</form>
</div>

{#snippet filters()}
	<div class="picks">
		{#each ['job', 'agent', 'datastore'] as const as key (key)}
			<Select label={key[0].toUpperCase() + key.slice(1)} value={qualifier(q, key)} options={options(key)} onchange={(v) => setQuery(withQualifier(q, key, v))} />
		{/each}
		<Select label="Trigger" value={qualifier(q, 'trigger')} options={[['schedule', 'Scheduled'], ['manual', 'Manual']]} onchange={(v) => setQuery(withQualifier(q, 'trigger', v))} />
	</div>
{/snippet}

{#if parsed.problem}
	<div class="fb-empty"><strong>{parsed.problem}</strong><a class="fb-btn" href="/ui/runs">Clear filters</a></div>
{:else}
	<RunList filter={parsed.filter} {filters}>
		{#snippet empty()}<strong>{q ? 'No runs match' : 'No backups have run yet'}</strong>
			{#if q}<a class="fb-btn" href="/ui/runs">Clear filters</a>{:else}<span class="fb-muted">Runs show up here when a job starts, on its schedule or with Run now.</span>{/if}{/snippet}
	</RunList>
{/if}
