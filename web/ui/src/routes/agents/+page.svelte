<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { can, capabilities, jobTypes, online, type Agent } from '#lib/api.ts';
	import Badge from '#lib/Badge.svelte';
	import { ago, dateTime, hasLabel, labelText, parseQuery, qualifier, withQualifier } from '#lib/format.ts';
	import Icon from '#lib/Icon.svelte';
	import LabelBadges from '#lib/LabelBadges.svelte';
	import { clock, lists } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import Select from '#lib/Select.svelte';
	import Status from '#lib/Status.svelte';

	const q = $derived(page.url.searchParams.get('q') ?? '');
	const setQuery = (v: string) => goto(v ? '?q=' + encodeURIComponent(v) : '?', { replace: true, reset: false });

	const all = $derived(lists.agents.data ?? []);
	const up = $derived(new Set(all.filter((a) => online(a, clock.now)).map((a) => a.id)));
	const platform = (a: Agent) => `${a.os}/${a.arch}`;
	const jobs = (a: Agent) => (lists.jobs.data ?? []).filter((j) => j.agent_id === a.id && j.enabled).length;

	const qualifiers: Record<string, (a: Agent, v: string) => boolean> = {
		is: (a, v) => (v === 'online' ? up.has(a.id) : v === 'offline' ? !up.has(a.id) : v === 'outdated' ? a.behind : false),
		platform: (a, v) => platform(a) === v || a.os === v,
		can: (a, v) => a.job_types.includes(v),
		label: (a, v) => hasLabel(a.labels, v)
	};
	const shown = $derived.by(() => {
		const want = parseQuery(q);
		return all
			.filter((a) => want.every(([k, v]) => (k ? (qualifiers[k]?.(a, v) ?? false) : a.hostname.toLowerCase().includes(v.toLowerCase()))))
			.sort((a, b) => Number(up.has(a.id)) - Number(up.has(b.id)) || a.hostname.localeCompare(b.hostname));
	});
	const unique = (v: string[]) => [...new Set(v)].sort();
	const pick = (key: string) => (v: string) => setQuery(withQualifier(q, key, v));
</script>

<svelte:head><title>Agents | FallBCK</title></svelte:head>
<div class="head">
	<div>
		<h1 class="fb-display">Agents</h1>
		<p>{#if lists.agents.data}{`${up.size} of ${all.length} online. `}{/if}Agents dial out to this server; no ports are opened towards your hosts.</p>
	</div>
	<div class="actions">
		<label class="query">
			<Icon name="search" />
			<input type="search" value={q} oninput={(e) => setQuery(e.currentTarget.value)} aria-label="Filter agents" placeholder="Search  can:database label:team=web" />
		</label>
		{#if can('agents:enroll')}<a class="fb-btn fb-btn--primary" href="/ui/agents/new">Add agent</a>{/if}
	</div>
</div>

<section class="fb-frame" aria-label="Agents">
	<div class="fb-list__bar">
		<div class="fb-filters" role="group" aria-label="Status">
			{#each [['', 'All', all.length], ['online', 'Online', up.size], ['offline', 'Offline', all.length - up.size]] as const as [key, label, n] (key)}
				<button type="button" class="fb-filter" aria-pressed={qualifier(q, 'is') === key} onclick={() => setQuery(withQualifier(q, 'is', key))}>{label} <span class="fb-counter">{n}</span></button>
			{/each}
		</div>
		<div class="picks">
			<Select label="Platform" value={qualifier(q, 'platform')} options={unique(all.map(platform))} onchange={pick('platform')} />
			<Select label="Can back up" value={qualifier(q, 'can')} options={unique(all.flatMap((a) => a.job_types)).map((t) => [t, jobTypes[t] ?? t])} onchange={pick('can')} />
			<Select label="Label" value={qualifier(q, 'label')} options={unique(all.flatMap((a) => Object.entries(a.labels ?? {}).map(labelText)))} onchange={pick('label')} />
		</div>
	</div>
	<div class="fb-list__cols" aria-hidden="true">
		<span style:width="32px"></span><span class="grow">Agent</span><span style:width="140px">Labels</span><span style:width="230px">Can back up</span>
		<span class="right" style:width="60px">Jobs</span><span style:width="110px">Version</span><span class="right" style:width="100px">Last seen</span>
	</div>
	<Loading of={lists.agents}>
		{#snippet children()}
			<ul class="rows">
				{#each shown as a (a.id)}
					{@const isUp = up.has(a.id)}
					<li class="fb-row">
						<div class="fb-row__status"><Status status={isUp ? 'online' : 'offline'} /></div>
						<div class="fb-row__main">
							<a class="fb-row__title" href="/ui/agents/{a.id}">{a.hostname}</a>
							<div class="fb-row__meta">
								<Badge icon="agent" kind="Platform" text={platform(a)} />
								{#if !isUp}<span class="bad">Offline{jobs(a) ? ` · ${jobs(a)} job${jobs(a) === 1 ? '' : 's'} won't run` : ''}</span>{/if}
							</div>
						</div>
						<div class="fb-row__col wide badges" style:width="140px"><LabelBadges labels={a.labels} /></div>
						<div class="fb-row__col wide badges" style:width="230px">{#each capabilities(a) as [type, label] (type + label)}<Badge look="outline" text={label} />{/each}</div>
						<div class="fb-row__col wide right" style:width="60px"><span class="fb-sr">Jobs:</span> {jobs(a)}</div>
						<div class="fb-row__col wide fb-mono" style:width="110px"><span class="fb-sr">Version:</span>{a.version || '–'}{#if a.behind}<br /><small class="warn">Update ready</small>{/if}</div>
						<div class="fb-row__col right" style:width="100px" title={dateTime(a.last_seen_at)}><span class="fb-sr">Last seen:</span> {ago(a.last_seen_at, clock.now)}</div>
					</li>
				{/each}
			</ul>
			{#if !all.length}
				<div class="pad"><div class="fb-empty"><strong>No agents yet</strong><span class="fb-muted">Install the agent on a host you want to back up.</span>
					{#if can('agents:enroll')}<a class="fb-btn fb-btn--primary" href="/ui/agents/new">Add agent</a>{/if}</div></div>
			{:else if !shown.length}
				<div class="pad"><div class="fb-empty"><strong>No agents match <code>{q}</code></strong><button type="button" class="fb-btn" onclick={() => setQuery('')}>Clear filters</button></div></div>
			{/if}
			<div class="fb-list__foot"><span>Showing {shown.length} of {all.length}</span></div>
		{/snippet}
	</Loading>
</section>
