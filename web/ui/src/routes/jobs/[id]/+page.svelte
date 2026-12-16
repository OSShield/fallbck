<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { api, can, jobTypes, online, runJob, setJobEnabled, type Job, type Run } from '#lib/api.ts';
	import ConfirmDelete from '#lib/ConfirmDelete.svelte';
	import { ago, dateTime, schedule } from '#lib/format.ts';
	import Icon from '#lib/Icon.svelte';
	import LabelBadges from '#lib/LabelBadges.svelte';
	import { act, clock, Live, lists, notify } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import RunList from '#lib/RunList.svelte';
	import RunRow from '#lib/RunRow.svelte';
	import { statusClass } from '#lib/Status.svelte';

	const id = $derived(page.params.id!);
	const tab = $derived(page.url.searchParams.get('tab') ?? '');
	const job = new Live<Job>(() => `/jobs/${id}`, ['job'], () => id);
	const runs = new Live<Run[]>(() => `/runs?job_id=${id}&limit=30`, ['run', 'progress']);

	const agent = $derived(lists.agents.data?.find((a) => a.id === job.data?.agent_id));
	const target = $derived(lists.targets.data?.find((t) => t.id === job.data?.target_id));
	const last = $derived(runs.data?.find((r) => ['completed', 'failed', 'partial'].includes(r.status)));
	const health = $derived(
		!job.data?.enabled ? ['Disabled', 'idle'] : !last ? ['Never ran', 'idle'] : last.status === 'completed' ? ['Healthy', 'ok'] : last.status === 'partial' ? ['Last run partial', 'warn'] : ['Failing', 'fail']
	);
	const strip = $derived([...(runs.data ?? [])].reverse());
	const count = (...s: string[]) => strip.filter((r) => s.includes(r.status)).length;

	const start = (j: Job) =>
		act(async () => {
			const r = await runJob(j.id);
			notify(`${j.name} started`, { href: `/ui/runs/${r.id}`, link: 'View run' });
		});
	const toggle = (j: Job) =>
		act(async () => {
			await setJobEnabled(j.id, !j.enabled);
			job.reload();
			notify(`${j.name} ${j.enabled ? 'disabled' : 'enabled'}`);
		});
	const remove = (j: Job) =>
		act(async () => {
			await api(`/jobs/${j.id}`, { method: 'DELETE' });
			notify(`${j.name} deleted`);
			await goto('/ui/jobs');
		});
	let confirmDelete = $state<ConfirmDelete>();
</script>

<svelte:head><title>{job.data?.name ?? 'Job'} | FallBCK</title></svelte:head>
<Loading of={job}>
	{#snippet children(j)}
		<div class="head detail">
			<h1><a class="fb-link" href="/ui/jobs">Jobs</a> / <strong>{j.name}</strong> <span class="fb-pill pill-{health[1]}">{health[0]}</span></h1>
			<div class="actions">
				{#if can('jobs:write')}<button type="button" class="fb-btn" onclick={() => toggle(j)}>{j.enabled ? 'Disable' : 'Enable'}</button>{/if}
				{#if can('jobs:run')}<button type="button" class="fb-btn fb-btn--primary" onclick={() => start(j)}><Icon name="play" size={14} />Run now</button>{/if}
			</div>
		</div>
		<nav class="fb-tabs" aria-label={j.name}>
			{#each [['', 'Overview'], ['runs', 'Runs'], ...(can('jobs:write', 'jobs:delete') ? [['settings', 'Settings']] : [])] as [key, label] (key)}
				<a class="fb-tab" href={key ? `?tab=${key}` : '?'} aria-current={tab === key ? 'page' : undefined}>{label}</a>
			{/each}
		</nav>

		{#if tab === 'runs'}
			<RunList filter="job_id={j.id}" job={false} />
		{:else if tab === 'settings'}
			<div class="settings">
				{#if can('jobs:write')}
					<section>
						<h2 class="fb-display">Configuration</h2>
						<p>Source, destination, schedule and labels are edited in the current UI for now.</p>
						<a class="fb-btn" href="/jobs?edit={j.id}">Edit this job</a>
					</section>
				{/if}
				<section>
					<h2 class="fb-display">Danger zone</h2>
					<div class="fb-danger">
						{#if can('jobs:write')}
							<div class="fb-danger__row">
								<div><strong>{j.enabled ? 'Disable' : 'Enable'} this job</strong><br /><small class="fb-muted">{j.enabled ? 'Stops scheduled runs. Existing snapshots in PBS are kept.' : 'It runs on its schedule again.'}</small></div>
								<button type="button" class="fb-btn" class:fb-btn--danger={j.enabled} onclick={() => toggle(j)}>{j.enabled ? 'Disable' : 'Enable'} job</button>
							</div>
						{/if}
						{#if can('jobs:delete')}
							<div class="fb-danger__row">
								<div><strong>Delete this job</strong><br /><small class="fb-muted">Removes the job and its run history from FallBCK. FallBCK can't delete snapshots; prune them in PBS.</small></div>
								<button type="button" class="fb-btn fb-btn--danger" onclick={() => confirmDelete?.open()}>Delete job</button>
							</div>
						{/if}
					</div>
				</section>
			</div>
			<ConfirmDelete bind:this={confirmDelete} kind="job" name={j.name} onconfirm={() => remove(j)} instead={j.enabled && can('jobs:write') ? { label: 'Disable instead', action: () => toggle(j) } : undefined}>
				<p>This removes the job and its run history from FallBCK.</p>
				<ul>
					<li>Snapshots already in {j.target_name} are <strong>kept</strong>. FallBCK can't delete them; prune them in PBS.</li>
					<li>The schedule stops right away.</li>
					<li>This can't be undone. To pause the job instead, disable it.</li>
				</ul>
			</ConfirmDelete>
		{:else}
			<div class="cols">
				<div class="col">
					{#if strip.length}
						<section>
							<h2 class="fb-display">Last {strip.length === 1 ? 'run' : `${strip.length} runs`}</h2>
							<div class="strip" role="img" aria-label="{count('completed')} succeeded, {count('failed', 'partial')} failed or partial">
								{#each strip as r (r.id)}<span class={r.status === 'completed' ? 'fb-strip__ok' : ['failed', 'partial'].includes(r.status) ? 'fb-hatch' : 'other'} title="#{r.number} {r.status}"></span>{/each}
							</div>
						</section>
					{/if}
					<section class="fb-frame">
						<div class="fb-frame__head"><h2 class="fb-frame__title">Recent runs</h2><a class="fb-link" href="?tab=runs">All runs</a></div>
						<Loading of={runs}>
							{#snippet children(list)}
								<ul class="rows">{#each list.slice(0, 5) as run (run.id)}<RunRow {run} job={false} />{/each}</ul>
								{#if !list.length}<div class="pad"><div class="fb-empty"><strong>Hasn't run yet</strong>
									<span class="fb-muted">{j.next_run_at ? `First run ${dateTime(j.next_run_at)}.` : 'It has no schedule, so start it yourself.'}</span>
									{#if can('jobs:run')}<button type="button" class="fb-btn" onclick={() => start(j)}>Run now</button>{/if}</div></div>{/if}
							{/snippet}
						</Loading>
					</section>
				</div>
				<aside>
					<h2 class="fb-display">About</h2>
					<dl class="about">
						<dt>Type</dt><dd>{jobTypes[j.job_type] ?? j.job_type}</dd>
						<dt>Agent</dt><dd>
							{#if agent}<a class="fb-link" href="/ui/agents/{agent.id}">{agent.hostname}</a>
								<span class={statusClass(online(agent, clock.now) ? 'online' : 'offline')}>● {online(agent, clock.now) ? 'online' : 'offline'}</span>
							{:else}{j.agent_name}{/if}</dd>
						{#if j.source}<dt>Source</dt><dd><code>{j.source}</code></dd>{/if}
						<dt>Datastore</dt><dd>{[j.target_name, target?.namespace].filter(Boolean).join(' / ')} · {j.direct_pbs ? 'directly from the agent' : 'via tunnel'}</dd>
						<dt>Schedule</dt><dd>{schedule(j.schedule_cron)}{' '}{#if j.next_run_at}<span title={dateTime(j.next_run_at)}> {'· next'} {ago(j.next_run_at, clock.now)}</span>{/if}</dd>
						{#if target}
							<dt>Encryption</dt><dd>{#if target.encryption_mode === 'encrypt'}On the agent{#if target.key_ring_name} · key ring <em>{target.key_ring_name}</em>{/if}{:else}None{/if}</dd>
							<dt>Format</dt><dd>PXAR {target.pxar_format}</dd>
						{/if}
						{#if Object.keys(j.labels ?? {}).length}<dt>Labels</dt><dd class="badges"><LabelBadges labels={j.labels} /></dd>{/if}
					</dl>
					<p class="rule">Retention is handled by a prune job in PBS. Restore from the PBS UI.</p>
				</aside>
			</div>
		{/if}
	{/snippet}
</Loading>
