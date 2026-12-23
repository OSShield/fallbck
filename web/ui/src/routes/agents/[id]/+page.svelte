<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { api, can, capabilities, online, session, type Agent, type Alert } from '#lib/api.ts';
	import Blocks from '#lib/Blocks.svelte';
	import ConfirmDelete from '#lib/ConfirmDelete.svelte';
	import type { Block } from '#lib/details.ts';
	import { ago, bytes, dateTime, duration, labelText, parseLabels } from '#lib/format.ts';
	import Icon from '#lib/Icon.svelte';
	import JobRow from '#lib/JobRow.svelte';
	import LabelBadges from '#lib/LabelBadges.svelte';
	import { act, clock, Live, lists, notify } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import RunList from '#lib/RunList.svelte';

	const id = $derived(page.params.id!);
	const tab = $derived(page.url.searchParams.get('tab') ?? '');
	const agent = new Live<Agent>(() => `/agents/${id}`, ['agent'], () => id);
	const up = $derived(!!agent.data && online(agent.data, clock.now));
	// Going offline changes nothing in the database, so ask again when that happens
	const alerts = new Live<Alert[]>(() => `/agents/${id}/alerts${up ? '' : '?offline'}`, ['agent', 'job', 'run']);
	const jobs = $derived((lists.jobs.data ?? []).filter((j) => j.agent_id === id));

	const found = $derived.by((): [string, string][] => {
		const a = agent.data;
		if (!a) return [];
		const tools = Object.values(a.inventory?.tools ?? {}).flat();
		const about: Record<string, string> = {
			filesystem: 'Any local path, with change detection', docker: 'Definitions, compose files and volumes', pve: "The node's configuration",
			kubernetes: 'API resources and persistent volumes', vcs: `git ${a.git_version} found`, m365: 'Mail, OneDrive, SharePoint and Teams',
			remote: (a.remote_backends ?? []).join(', '), database: tools.map((t) => [t.name, t.version].filter(Boolean).join(' ')).join(', ') || 'Client tools found'
		};
		const seen = new Set<string>();
		return capabilities(a).map(([type, label]) => {
			const first = !seen.has(type);
			seen.add(type);
			return [label, first ? about[type] : 'Client tools found'];
		});
	});
	const profiles = $derived.by(() => {
		const i = agent.data?.inventory;
		return i && [i.profiles, i.vcs_profiles, i.m365_profiles, i.remote_profiles].flatMap((p) => p ?? []).map((p) => p.name);
	});
	const disks = $derived(
		(['spool', 'data', 'vcs_state'] as const).flatMap((k) => {
			const d = agent.data?.inventory?.[k];
			return d ? [{ name: { spool: 'Spool', data: 'Data', vcs_state: 'Git mirrors' }[k], ...d }] : [];
		})
	);

	const inventory = $derived.by((): Block[] => {
		const d = agent.data?.inventory_detail;
		if (!d) return [];
		const out: Block[] = [{
			title: 'Agent settings',
			facts: [
				['Config file', d.config_path ? { code: d.config_path } : '–'], ['Data directory', d.data_dir ? { code: d.data_dir } : '–'],
				...Object.entries(d.settings ?? {}).map(([k, v]): [string, { code: string }] => [k, { code: v }]),
				...(d.pve ? [['Proxmox VE node', [d.pve.node, d.pve.version].filter(Boolean).join(', ')] as [string, string]] : [])
			]
		}];
		if (d.docker?.containers?.length) out.push({ title: 'Containers', table: { head: ['Name', 'Image', 'State', 'Project'], rows: d.docker.containers.map((c) => [{ code: c.name }, c.image, c.state, c.project || '–']) } });
		if (d.docker?.volumes?.length) out.push({ title: 'Volumes', table: { head: ['Name', 'Driver'], rows: d.docker.volumes.map((v) => [{ code: v.name }, v.driver || '–']) } });
		if (d.kubernetes?.namespaces?.length) out.push({ title: 'Namespaces', table: { head: ['Name', 'PVCs'], rows: d.kubernetes.namespaces.map((n) => [{ code: n.name }, String(n.pvcs)]) } });
		return out;
	});

	let busy = $state('');
	let logs = $state.raw<{ at: string; lines: string }>();
	/** One agent action at a time: its name is what the button shows while it runs */
	async function action(name: string, path: string, o: { method?: string; body?: unknown; done?: string } = {}) {
		busy = name;
		const result = await act(async () => {
			const r = await api<any>(`/agents/${id}${path}`, { method: o.method ?? 'POST', body: o.body });
			agent.reload();
			if (o.done) notify(o.done);
			return r;
		});
		busy = '';
		return result;
	}
	const remove = async (a: Agent) => {
		if (await action('delete', '', { method: 'DELETE', done: `${a.hostname} deleted` })) await goto('/ui/agents');
	};
	let confirmDelete = $state<ConfirmDelete>();
</script>

<svelte:head><title>{agent.data?.hostname ?? 'Agent'} | FallBCK</title></svelte:head>
<Loading of={agent}>
	{#snippet children(a)}
		<div class="head detail">
			<h1><a class="fb-link" href="/ui/agents">Agents</a> / <strong>{a.hostname}</strong>
				<span class="fb-pill pill-{up ? 'good' : 'fail'}">{up ? `Online · last heartbeat ${ago(a.last_seen_at, clock.now)}` : `Offline · last seen ${ago(a.last_seen_at, clock.now)}`}</span></h1>
			<div class="actions">
				{#if can('jobs:write')}<a class="fb-btn fb-btn--primary" href="/ui/jobs/new?agent={a.id}"><Icon name="plus" size={14} />New backup job</a>{/if}
			</div>
		</div>
		<nav class="fb-tabs" aria-label={a.hostname}>
			{#each [['', 'Overview'], ...(can('jobs:read') ? [['runs', 'Runs']] : []), ['host', 'Host'], ...(can('agents:write', 'agents:delete') ? [['settings', 'Settings']] : [])] as [key, label] (key)}
				<a class="fb-tab" href={key ? `?tab=${key}` : '?'} aria-current={tab === key ? 'page' : undefined}>{label}</a>
			{/each}
		</nav>

		{#if tab === 'runs'}
			<RunList filter="agent_id={a.id}" />
		{:else if tab === 'host'}
			<div class="head">
				<p>{a.inventory_detail_at ? `Read ${ago(a.inventory_detail_at, clock.now)}` : 'Settings, containers, volumes and namespaces, read from the agent when you ask for them.'}</p>
				{#if can('agents:write')}
					<div class="actions">
						<button type="button" class="fb-btn" disabled={!up || !!busy} onclick={async () => (logs = await action('logs', '/logs'))}>{busy === 'logs' ? 'Fetching…' : 'Show agent log'}</button>
						<button type="button" class="fb-btn" disabled={!up || !!busy} onclick={() => action('inventory', '/inventory', { done: 'Host details refreshed' })}>{busy === 'inventory' ? 'Refreshing…' : 'Refresh host details'}</button>
					</div>
				{/if}
			</div>
			{#if logs}<section class="fb-code"><div class="fb-code__bar">Agent log, {dateTime(logs.at)}</div><pre class="tall">{logs.lines || 'No log lines'}</pre></section>{/if}
			<Blocks blocks={inventory} />
		{:else if tab === 'settings'}
			<div class="settings">
				{#if can('agents:write')}
					<form onsubmit={(e) => {
						e.preventDefault();
						action('labels', '/labels', { method: 'PUT', body: { labels: parseLabels(new FormData(e.currentTarget).get('labels') as string) }, done: 'Labels saved' });
					}}>
						<h2 class="fb-display">Labels</h2>
						<label class="fb-field">Labels
							<input class="fb-input" name="labels" value={Object.entries(a.labels ?? {}).map(labelText).join(' ')} placeholder="team=data env=prod" />
							<span class="fb-field__hint">key=value, separated by spaces. They decide who can see the agent; its jobs keep their own labels.</span></label>
						<button class="fb-btn fb-btn--primary" disabled={!!busy}>{busy === 'labels' ? 'Saving…' : 'Save labels'}</button>
					</form>
					<section>
						<h2 class="fb-display">Agent</h2>
						<label class="fb-check"><input type="checkbox" checked={a.debug_logging} disabled={!!busy}
							onchange={(e) => action('debug', '/debug', { body: { enabled: e.currentTarget.checked }, done: 'Saved. The agent applies it with its next heartbeat.' })} />
							<span>Debug logging<span class="fb-check__desc">Applied with the next heartbeat, within 30 seconds.</span></span></label>
						{#if a.self_update}
							<label class="fb-check"><input type="checkbox" checked={a.auto_update} disabled={!!busy}
								onchange={(e) => action('auto', '/auto-update', { body: { enabled: e.currentTarget.checked }, done: 'Saved' })} />
								<span>Update automatically<span class="fb-check__desc">Signed releases only, to the server's version, while no backup is running.</span></span></label>
							{#if a.behind && session.me.server.agent_updates}
								<button type="button" class="fb-btn" disabled={!!busy || !!a.update_requested_at} onclick={() => action('update', '/update', { done: 'The agent updates once no backup is running' })}>
									{a.update_requested_at ? 'Updating…' : `Update to ${session.me.server.version}`}</button>
							{/if}
						{:else if a.behind}<p class="fb-muted">This agent can't update itself (container, Kubernetes or Windows). Update its image or package.</p>{/if}
					</section>
				{/if}
				{#if can('agents:delete')}
					<section>
						<h2 class="fb-display">Danger zone</h2>
						<div class="fb-danger"><div class="fb-danger__row">
							<div><strong>Delete this agent</strong><br /><small class="fb-muted">Its access ends at once. Snapshots in PBS are kept.</small></div>
							<button type="button" class="fb-btn fb-btn--danger" onclick={() => confirmDelete?.open()}>Delete agent</button>
						</div></div>
					</section>
					<ConfirmDelete bind:this={confirmDelete} kind="agent" name={a.hostname} onconfirm={() => remove(a)}>
						<p>This removes the agent, its {jobs.length} job{jobs.length === 1 ? '' : 's'} and their run history from FallBCK.</p>
						<ul><li>Snapshots in PBS are <strong>kept</strong>. FallBCK can't delete them.</li><li>The agent has to enroll again to come back.</li><li>This can't be undone.</li></ul>
					</ConfirmDelete>
				{/if}
			</div>
		{:else}
			<div class="cols">
				<div class="col">
					{#each alerts.data ?? [] as al, i (i)}
						<div class="fb-alert fb-alert--{al.level}">
							<span class="fb-alert__icon"><Icon name={al.level === 'danger' ? 'fail' : 'warning'} size={18} /></span>
							<div class="grow"><strong>{al.title}</strong>{#if al.detail}<br />{al.detail}{/if}</div>
							{#if al.job_id}<a class="fb-link" href="/ui/jobs/{al.job_id}">Open job</a>{/if}
						</div>
					{/each}
					{#if a.update_error}<div class="fb-alert fb-alert--danger"><span class="fb-alert__icon"><Icon name="fail" size={18} /></span><div class="grow"><strong>The last update failed</strong><br />{a.update_error}</div></div>{/if}
					{#if can('jobs:read')}
						<section class="fb-frame">
							<div class="fb-frame__head"><h2 class="fb-frame__title">Backup jobs on this agent</h2>{#if can('jobs:write')}<a class="fb-link" href="/ui/jobs/new?agent={a.id}">Add a job</a>{/if}</div>
							<ul class="rows">{#each jobs as job (job.id)}<JobRow {job} compact />{/each}</ul>
							{#if lists.jobs.data && !jobs.length}<div class="pad"><div class="fb-empty"><strong>Nothing is backed up from here yet</strong></div></div>{/if}
						</section>
					{/if}
					<section class="fb-frame">
						<div class="fb-frame__head"><h2 class="fb-frame__title">What it can back up</h2></div>
						<div class="cells">{#each found as [label, text] (label)}<div><strong>{label}</strong><small>{text}</small></div>{/each}</div>
					</section>
				</div>
				<aside>
					<h2 class="fb-display">About</h2>
					<dl class="about">
						<dt>Platform</dt><dd>{a.os} · {a.arch}</dd>
						<dt>IP address</dt><dd><code>{a.ip_address || '–'}</code></dd>
						<dt>Version</dt><dd>{a.version || 'unknown'} · {a.behind ? `server has ${session.me.server.version}` : 'up to date'}</dd>
						<dt>Updates</dt><dd>{!a.self_update ? 'Through its image or package' : a.auto_update ? 'Automatic, signed releases only' : 'When you ask for them'}</dd>
						<dt>Enrolled</dt><dd>{dateTime(a.created_at)}</dd>
						{#if a.inventory?.uptime_seconds}<dt>Up for</dt><dd>{duration(a.inventory.uptime_seconds * 1000)}</dd>{/if}
						{#each disks as d (d.name)}<dt>{d.name} free</dt><dd title={d.path}>{bytes(d.free_bytes)}</dd>{/each}
						{#if profiles}<dt>Credentials</dt><dd>{profiles.length ? `${profiles.length} kept on the agent: ${profiles.join(', ')}` : 'None kept on the agent'}</dd>{/if}
						{#if Object.keys(a.labels ?? {}).length}<dt>Labels</dt><dd class="badges"><LabelBadges labels={a.labels} /></dd>{/if}
					</dl>
					<p class="rule">The agent only dials out and only takes work from its own queue. Delete it under Settings if the host is lost or compromised.</p>
				</aside>
			</div>
		{/if}
	{/snippet}
</Loading>
