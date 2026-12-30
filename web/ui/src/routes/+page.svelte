<script lang="ts">
	import { can, online, type Run, type RunStats } from '#lib/api.ts';
	import { ago, bytes, clockTime, dateTime, schedule } from '#lib/format.ts';
	import Icon from '#lib/Icon.svelte';
	import { clock, Live, lists } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import RunRow from '#lib/RunRow.svelte';
	import Status from '#lib/Status.svelte';

	const seeRuns = can('jobs:read');
	const runs = new Live<Run[]>(() => (seeRuns ? '/runs?limit=5' : null), ['run', 'progress']);
	const failures = new Live<Run[]>(() => (seeRuns ? '/runs?status=failed,partial&limit=100' : null), ['run']);
	const stats = new Live<RunStats>(() => (seeRuns ? '/runs/stats' : null), ['run']);

	const agents = $derived(lists.agents.data ?? []);
	const jobs = $derived((lists.jobs.data ?? []).filter((j) => j.enabled));
	const targets = $derived(lists.targets.data ?? []);
	const offline = $derived(agents.filter((a) => !online(a, clock.now)));
	const failing = $derived(jobs.filter((j) => j.last_run && ['failed', 'partial'].includes(j.last_run.status)));
	const badTargets = $derived(targets.filter((t) => t.token_check && t.token_check.status !== 'ok'));

	const day = $derived(stats.data?.last_24h ?? {});
	const ended = $derived((day.completed ?? 0) + (day.failed ?? 0) + (day.partial ?? 0));
	const cards = $derived(
		(
			[
				['Agents', agents.length - offline.length, agents.length, 'online', '/ui/agents', !!lists.agents.data],
				['Sources', jobs.length - failing.length, jobs.length, 'healthy', '/ui/jobs', !!lists.jobs.data],
				['Successful runs, 24h', day.completed ?? 0, ended, 'succeeded', '/ui/runs', !!stats.data],
				['Datastores', targets.length - badTargets.length, targets.length, 'healthy', '/ui/settings/datastores', !!lists.targets.data]
			] as const
		).filter((c) => c[5])
	);

	const tokenProblems: Record<string, [string, string]> = {
		excess: ['token has more than Datastore.Backup', 'A compromised server could delete backups with this token. Restrict it in PBS.'],
		missing: ["token can't write backups", "It lacks Datastore.Backup on this datastore, so backups fail."]
	};
	const attention = $derived([
		...failing.map((j) => {
			const run = failures.data?.find((r) => r.id === j.last_run!.run_id);
			const partial = j.last_run!.status === 'partial';
			return {
				key: j.id, status: j.last_run!.status, title: partial ? `${j.name} finished with errors` : `${j.name} failed`,
				text: [run?.error_message.split('\n')[0], run && `run #${run.number}`, ago(j.last_run!.at, clock.now)].filter(Boolean).join(' · '),
				href: `/ui/runs/${j.last_run!.run_id}`, link: 'View run'
			};
		}),
		...offline.map((a) => {
			const n = jobs.filter((j) => j.agent_id === a.id).length;
			return {
				key: a.id, status: 'offline', title: `${a.hostname} is offline`,
				text: `Last seen ${ago(a.last_seen_at, clock.now)}${n ? ` · ${n} job${n === 1 ? '' : 's'} won't run until it reconnects` : ''}`, href: `/ui/agents/${a.id}`, link: 'Open agent'
			};
		}),
		...badTargets.map((t) => {
			const [title, text] = tokenProblems[t.token_check!.status] ?? ["couldn't be checked", t.token_check!.error ?? ''];
			return { key: t.id, status: 'warning', title: `${t.name} ${title}`, text, href: `/ui/settings/datastores/${t.id}`, link: 'Open datastore' };
		})
	]);

	const upcoming = $derived(jobs.filter((j) => j.next_run_at).sort((a, b) => a.next_run_at!.localeCompare(b.next_run_at!)).slice(0, 5));

	const days = $derived(stats.data?.days ?? []);
	const most = $derived(Math.max(1, ...days.map((d) => d.succeeded + d.failed)));
	const total = $derived(days.reduce((n, d) => [n[0] + d.succeeded, n[1] + d.failed], [0, 0]));

	// A fresh install, as far as this user can tell, gets the three steps instead of empty panels
	const steps = $derived([
		{ done: targets.length > 0, title: 'Connect a datastore', text: 'A Proxmox Backup Server datastore and an API token with Datastore.Backup.', href: '/ui/settings/datastores/new', action: 'Add datastore', ok: can('targets:write') },
		{ done: agents.length > 0, title: 'Add an agent', text: 'Install the agent on a host you want to back up. It dials out to this server; no ports to open.', href: '/ui/agents/new', action: 'Add agent', ok: can('agents:enroll') },
		{ done: (lists.jobs.data ?? []).length > 0, title: 'Create a backup job', text: 'Pick what to back up on the agent, where it goes and when it runs.', href: '/ui/jobs/new', action: 'New backup job', ok: can('jobs:write') }
	]);
	const done = $derived(steps.filter((s) => s.done).length);
	const loaded = $derived(!!lists.agents.data && !!lists.jobs.data && !!lists.targets.data);
	const fresh = $derived(loaded && !steps[2].done && can('jobs:write'));
	const next = $derived(steps.findIndex((s) => !s.done));
</script>

<svelte:head><title>Overview | FallBCK</title></svelte:head>

{#if fresh}
	<div class="welcome">
		<h1 class="fb-display">Welcome to FallBCK</h1>
		<p>Three steps to your first backup. FallBCK writes to your Proxmox Backup Server and never needs more than Datastore.Backup, so it can't delete what's already there.</p>
		<section class="fb-frame">
			<div class="fb-frame__head"><h2 class="fb-frame__title">Getting started · {done} of 3 done</h2><div class="fb-meter"><span style:width="{(done / 3) * 100}%"></span></div></div>
			<ol class="rows">
				{#each steps as s, i (s.title)}
					<li class="fb-row">
						<span class="step" class:done={s.done}>{#if s.done}<Icon name="check" />{:else}{i + 1}{/if}</span>
						<div class="fb-row__main"><strong>{s.title}</strong><div class="fb-muted">{s.text}</div></div>
						{#if s.done}<span class="good">Done</span>{:else if s.ok}<a class="fb-btn" class:fb-btn--primary={i === next} href={s.href}>{s.action}</a>{/if}
					</li>
				{/each}
			</ol>
		</section>
	</div>
{:else}
	<div class="head">
		<div>
			<h1 class="fb-display">Overview</h1>
			<p>{#if !cards.length}&nbsp;{:else if attention.length}{attention.length} item{attention.length === 1 ? ' needs' : 's need'} attention.{:else}Everything looks fine.{/if}</p>
		</div>
		<div class="actions">
			{#if can('agents:enroll')}<a class="fb-btn" href="/ui/agents/new">Add agent</a>{/if}
			{#if can('jobs:write')}<a class="fb-btn fb-btn--primary" href="/ui/jobs/new">New backup job</a>{/if}
		</div>
	</div>

	{#if cards.length}
		<div class="fb-frame fb-stats">
			{#each cards as [label, n, of, word, href] (label)}
				<a class="fb-stat" {href}>
					<div class="grow">
						<div class="fb-stat__label">{label}</div>
						<div><span class="fb-stat__value">{n}<span class="fb-stat__of">/{of}</span></span> <small>{word}</small></div>
						<div class="fb-meter"><span style:width="{of ? (100 * n) / of : 0}%"></span></div>
					</div>
					<Icon name="right" />
				</a>
			{/each}
		</div>
	{/if}

	<div class="cols">
		<div class="col">
			{#if attention.length}
				<section class="fb-frame">
					<div class="fb-frame__head"><h2 class="fb-frame__title">Needs attention</h2></div>
					<ul class="rows">
						{#each attention as i (i.key)}
							<li class="fb-row top-aligned">
								<Status status={i.status} />
								<div class="fb-row__main"><a class="fb-row__title" href={i.href}>{i.title}</a><div class="small">{i.text}</div></div>
								<a class="fb-link small" href={i.href}>{i.link}</a>
							</li>
						{/each}
					</ul>
				</section>
			{/if}
			{#if seeRuns}
				<section>
					<div class="strip-head">
						<h2 class="fb-display">Run health, last 14 days <span>{total[0]} succeeded · {total[1]} failed</span></h2>
						<small class="legend"><i class="fb-strip__ok"></i> Succeeded <i class="fb-hatch"></i> Failed or partial</small>
					</div>
					<div class="fb-frame fb-strip" role="img" aria-label="Last 14 days: {total[0]} runs succeeded, {total[1]} failed or partial.">
						{#each days as d, i (d.date)}
							<div title="{d.date}: {d.succeeded} succeeded, {d.failed} failed">
								<div class="fb-strip__day">
									{#if d.failed}<div class="fb-hatch" style:height="{Math.max(4, (70 * d.failed) / most)}px"></div>{/if}
									<div class="fb-strip__ok" style:height="{(70 * d.succeeded) / most}px"></div>
								</div>
								<small>{i === days.length - 1 ? 'Today' : Number(d.date.slice(8))}</small>
							</div>
						{/each}
					</div>
				</section>
				<section class="fb-frame">
					<div class="fb-frame__head"><h2 class="fb-frame__title">Recent runs</h2><a class="fb-link" href="/ui/runs">View all runs</a></div>
					<Loading of={runs}>
						{#snippet children(list)}
							<ul class="rows">{#each list as run (run.id)}<RunRow {run} />{/each}</ul>
							{#if !list.length}<div class="pad"><div class="fb-empty"><strong>No backups have run yet</strong>{#if upcoming[0]}<span class="fb-muted">The first one starts {dateTime(upcoming[0].next_run_at)}.</span>{/if}</div></div>{/if}
						{/snippet}
					</Loading>
				</section>
			{/if}
		</div>
		<aside class="col">
			{#if upcoming.length}
				<section>
					<h2 class="fb-display">Upcoming</h2>
					<ul class="fb-frame rows">
						{#each upcoming as j (j.id)}
							<li class="fb-row top-aligned">
								<time class="fb-mono" datetime={j.next_run_at} title={dateTime(j.next_run_at)}>{clockTime(j.next_run_at!)}</time>
								<div class="fb-row__main"><a href="/ui/jobs/{j.id}">{j.name}</a><div class="small">{schedule(j.schedule_cron)} · {j.agent_name}</div></div>
							</li>
						{/each}
					</ul>
				</section>
			{/if}
			{#if targets.length}
				<section>
					<h2 class="fb-display">Datastores</h2>
					<ul class="usage">
						{#each targets as t (t.id)}
							{@const u = t.token_check?.usage}
							<li>
								<div><span>{[t.name, t.namespace].filter(Boolean).join(' / ')}</span><span class="fb-muted">{u ? `${bytes(u.used)} of ${bytes(u.total)}` : ''}</span></div>
								{#if u?.total}<div class="fb-meter" class:full={u.used / u.total > 0.8}><span style:width="{(100 * u.used) / u.total}%"></span></div>{/if}
							</li>
						{/each}
					</ul>
				</section>
			{/if}
		</aside>
	</div>
{/if}
