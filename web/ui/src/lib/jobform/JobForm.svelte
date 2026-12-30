<!-- New job and Edit job: one form, bound to the job record (see payload.ts) -->
<script lang="ts">
	import { goto } from '$app/navigation';
	import { api, ApiError, can, capabilities, online, session, type Agent, type Job } from '#lib/api.ts';
	import ErrorBox from '#lib/ErrorBox.svelte';
	import { labelText, parseLabels } from '#lib/format.ts';
	import { clock, lists, notify } from '#lib/live.svelte.ts';
	import Check from './Check.svelte';
	import Database from './Database.svelte';
	import Docker from './Docker.svelte';
	import Files from './Files.svelte';
	import Kubernetes from './Kubernetes.svelte';
	import M365 from './M365.svelte';
	import { blank, dailyCron, fromJob, scheduleKind, toPayload, type JobState, type Schedule } from './payload.ts';
	import Pve from './Pve.svelte';
	import Remote from './Remote.svelte';
	import Vcs from './Vcs.svelte';

	/** The job to edit, or the agent and type to start a new one with */
	let { initial }: { initial: Job | { agent_id?: string; job_type?: string } } = $props();

	const start = (): JobState => {
		if ('id' in initial) return fromJob(initial);
		const s = blank();
		Object.assign(s, { agent_id: initial.agent_id ?? '', job_type: initial.job_type ?? s.job_type });
		return s;
	};
	const first = start();
	let job = $state(first);
	const editing = !!first.id;

	const types = [
		['filesystem', 'Files', 'Directories and volumes'],
		['database', 'Database', 'PostgreSQL, MySQL, MongoDB, SQL Server'],
		['pve', 'Proxmox VE host', 'Host config and data paths'],
		['docker', 'Docker host', 'Volumes, containers, compose files'],
		['m365', 'Microsoft 365', 'Mail, OneDrive, SharePoint, Teams'],
		['vcs', 'Git repositories', 'GitHub, GitLab, any git server'],
		['remote', 'Remote storage', 'S3, Azure, SFTP, SMB, WebDAV'],
		['kubernetes', 'Kubernetes', 'Namespaces, PVCs, manifests']
	] as const;

	const agents = $derived([...(lists.agents.data ?? [])].sort((a, b) => a.hostname.localeCompare(b.hostname)));
	const agent = $derived(agents.find((a) => a.id === job.agent_id));
	const runs = (a: Agent | undefined, t: string) => !a || a.job_types.includes(t);
	const agentLabel = (a: Agent) => [a.hostname, a.agent_type === 'kubernetes' ? 'Kubernetes' : a.os, online(a, clock.now) ? 'online' : 'offline'].join(' · ');

	function pickAgent(id: string) {
		job.agent_id = id;
		const a = agents.find((x) => x.id === id);
		if (!a) return;
		// What the new agent can't run gives way to the first thing it can
		if (!runs(a, job.job_type) && a.job_types.length) job.job_type = a.job_types[0];
		const engines = a.agent_type === 'kubernetes' ? [] : (a.db_engines ?? []);
		if (engines.length && !engines.includes(job.db_config.engine)) job.db_config.engine = engines[0];
	}
	if (!editing && first.agent_id) pickAgent(first.agent_id);

	const targets = $derived(lists.targets.data ?? []);
	const target = $derived(targets.find((t) => t.id === job.target_id));
	$effect(() => {
		if (!job.target_id && targets.length === 1) job.target_id = targets[0].id;
	});

	const [kind0, time0] = scheduleKind(first.schedule_cron);
	let sched = $state<Schedule>(kind0);
	let time = $state(time0);
	function pickSchedule(k: Schedule) {
		sched = k;
		if (k === 'manual') job.schedule_cron = '';
		if (k === 'hourly') job.schedule_cron = '0 * * * *';
		if (k === 'daily') job.schedule_cron = dailyCron(time);
		if (k === 'cron' && !job.schedule_cron) job.schedule_cron = dailyCron(time);
	}

	let labelsText = $state<string>();
	let vcsProvider = $state('');
	let busy = $state(false);
	let error = $state<ApiError>();

	async function save(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		error = undefined;
		try {
			const body = toPayload($state.snapshot(job) as JobState, { agentType: agent?.agent_type, vcsProvider });
			const saved = await api<Job>(editing ? `/jobs/${job.id}` : '/jobs', { method: editing ? 'PUT' : 'POST', body });
			notify(editing ? `${saved.name} saved` : `${saved.name} created`);
			await goto(`/ui/jobs/${saved.id}`);
		} catch (err) {
			error = err instanceof ApiError ? err : new ApiError(String(err));
		} finally {
			busy = false;
		}
	}
</script>

<!-- A field the browser rejects inside a closed Advanced section opens it, so the message shows -->
<form class="jobform" onsubmit={save} oninvalidcapture={(e) => (e.target as HTMLElement).closest('details')?.setAttribute('open', '')}>
	<div class="row">
		<label class="fb-field">Agent&nbsp;*
			<select class="fb-select" value={job.agent_id} onchange={(e) => pickAgent(e.currentTarget.value)} required>
				<option value="">Choose an agent</option>
				{#each agents as a (a.id)}<option value={a.id}>{agentLabel(a)}</option>{/each}
			</select>
		</label>
		<span class="slash" aria-hidden="true">/</span>
		<label class="fb-field grow">Job name&nbsp;*<input class="fb-input" bind:value={job.name} required maxlength="200" placeholder="web-01 nightly" /></label>
	</div>
	{#if !editing && can('agents:enroll')}
		<p class="fb-field__hint">Agent not listed? <a class="fb-link" href="/ui/agents/new">Add an agent</a> first.</p>
	{/if}

	<section>
		<h2 class="fb-display">What should be backed up?</h2>
		{#if agent}
			<p class="fb-muted">Types this agent can't run are greyed out. {agent.hostname} can back up {capabilities(agent).map((c) => c[1]).join(', ') || 'nothing yet'}.</p>
		{/if}
		<div class="fb-choices">
			{#each types as [id, name, desc] (id)}
				<button type="button" class="fb-choice" aria-pressed={job.job_type === id} disabled={!runs(agent, id)} onclick={() => (job.job_type = id)}>
					<strong>{name}</strong><small>{desc}</small>
				</button>
			{/each}
		</div>
	</section>

	<section>
		<h2 class="fb-display">Source</h2>
		{#if job.job_type === 'database'}<Database bind:job {agent} />
		{:else if job.job_type === 'kubernetes'}<Kubernetes bind:job />
		{:else if job.job_type === 'pve'}<Pve bind:job />
		{:else if job.job_type === 'docker'}<Docker bind:job />
		{:else if job.job_type === 'm365'}<M365 bind:job />
		{:else if job.job_type === 'vcs'}<Vcs bind:job bind:provider={vcsProvider} />
		{:else if job.job_type === 'remote'}<Remote bind:job />
		{:else}<Files bind:job />{/if}
	</section>

	<section>
		<h2 class="fb-display">Destination</h2>
		<label class="fb-field">Datastore&nbsp;*
			<select class="fb-select" bind:value={job.target_id} required>
				<option value="">Choose a datastore</option>
				{#each targets as t (t.id)}<option value={t.id}>{t.name} ({t.datastore}{t.namespace ? ` / ${t.namespace}` : ''})</option>{/each}
			</select>
			{#if target}
				<span class="fb-field__hint">
					Writes to {target.namespace ? `namespace ${target.namespace} in` : 'the root of'} {target.datastore} on {target.endpoint}.
					{target.encryption_mode === 'encrypt' ? `Encrypted on the agent with key ring ${target.key_ring_name ?? ''}.` : 'Not encrypted on the agent.'}
					These are set on the datastore.
				</span>
			{:else if targets.length === 0}
				<span class="fb-field__hint">No datastores yet. {#if can('targets:write')}<a class="fb-link" href="/ui/settings/datastores/new">Add one</a> first.{/if}</span>
			{/if}
		</label>
		<fieldset class="group">
			<legend>Connection</legend>
			<label class="fb-check"><input type="radio" name="conn" checked={!job.direct_pbs} onchange={() => (job.direct_pbs = false)} /><span>Through the FallBCK tunnel <span class="fb-badge fb-badge--outline">Recommended</span><span class="fb-check__desc">The agent never sees PBS credentials. A short-lived ticket pins this datastore.</span></span></label>
			<label class="fb-check"><input type="radio" name="conn" checked={job.direct_pbs} onchange={() => (job.direct_pbs = true)} /><span>Directly to PBS<span class="fb-check__desc">Faster on the same network. The agent{job.job_type === 'kubernetes' ? ' and its workers get' : ' gets'} the datastore's token for each run.</span></span></label>
		</fieldset>
		<p class="fb-field__hint">Retention is a prune job on the PBS datastore. FallBCK never prunes or deletes snapshots.</p>
	</section>

	<section>
		<h2 class="fb-display">Schedule</h2>
		<div class="fb-segmented" role="group" aria-label="Schedule">
			{#each [['manual', 'Manual only'], ['hourly', 'Hourly'], ['daily', 'Daily'], ['cron', 'Custom (cron)']] as const as [k, name] (k)}
				<button type="button" aria-pressed={sched === k} onclick={() => pickSchedule(k)}>{name}</button>
			{/each}
		</div>
		{#if sched === 'daily'}
			<label class="fb-field inline">At <input class="fb-input" type="time" bind:value={time} onchange={() => (job.schedule_cron = dailyCron(time))} required /> <span class="fb-muted">server time ({session.me.server.timezone || 'UTC'})</span></label>
		{:else if sched === 'cron'}
			<label class="fb-field">Cron expression<input class="fb-input fb-input--mono" bind:value={job.schedule_cron} required placeholder="0 2 * * 1-5" /><span class="fb-field__hint">Server time ({session.me.server.timezone || 'UTC'}). <code>@daily</code> and <code>@every 6h</code> work too.</span></label>
		{:else if sched === 'manual'}
			<p class="fb-muted">Runs only when you click Run now or call the API.</p>
		{/if}
		<Check bind:checked={job.enabled} label="Enabled" desc="Turn off to keep the job but stop its scheduled runs." />
	</section>

	<section>
		<h2 class="fb-display">Labels</h2>
		<label class="fb-field">Labels
			<input class="fb-input fb-input--mono" placeholder="team=web env=prod"
				bind:value={() => labelsText ?? Object.entries(job.labels ?? {}).map(labelText).join(' '), (v) => { labelsText = v; job.labels = parseLabels(v); }} />
			<span class="fb-field__hint">key=value, separated by spaces. Access bindings select jobs by label; you can only set labels inside your own access scope.</span>
		</label>
		{#if ['filesystem', 'kubernetes'].includes(job.job_type)}
			<details class="advanced">
				<summary>Advanced</summary>
				<label class="fb-field">Backup group<input class="fb-input fb-input--mono" bind:value={job.backup_id} pattern={'[A-Za-z0-9_][A-Za-z0-9._-]*'} placeholder="Default: the agent's ID" /><span class="fb-field__hint">Changing it starts a new snapshot chain.</span></label>
			</details>
		{/if}
	</section>

	{#if error}<ErrorBox {error} />{/if}
	<div class="foot">
		<a class="fb-btn" href={editing ? `/ui/jobs/${job.id}` : '/ui/jobs'}>Cancel</a>
		<button type="submit" class="fb-btn fb-btn--primary" disabled={busy}>{editing ? 'Save changes' : 'Create job'}</button>
	</div>
</form>
