<script lang="ts">
	import { act, clock, notify } from './live.svelte';
	import { can, jobTypes, runJob, setJobEnabled, type Job } from './api';
	import Badge from './Badge.svelte';
	import { ago, dateTime, schedule } from './format';
	import Icon from './Icon.svelte';
	import LabelBadges from './LabelBadges.svelte';
	import Status from './Status.svelte';

	// compact: on an agent's page, without the type, labels and actions columns
	let { job, compact = false }: { job: Job; compact?: boolean } = $props();
	const bad = $derived(job.last_run && ['failed', 'partial'].includes(job.last_run.status));

	const run = () =>
		act(async () => {
			const { id } = await runJob(job.id);
			notify(`${job.name} started`, { href: `/ui/runs/${id}`, link: 'View run' });
		});
	const toggle = () =>
		act(async () => {
			await setJobEnabled(job.id, !job.enabled);
			notify(`${job.name} ${job.enabled ? 'disabled' : 'enabled'}`);
		});
</script>

<li class="fb-row">
	<div class="fb-row__status"><Status status={job.last_run?.status ?? 'never'} /></div>
	<div class="fb-row__main">
		<a class="fb-row__title" href="/ui/jobs/{job.id}">{job.name}</a>
		<div class="fb-row__meta">
			<span class={compact ? '' : 'narrow'}><Badge look="outline" kind="Type" text={jobTypes[job.job_type] ?? job.job_type} /></span>
			{#if !compact}<Badge icon="agent" kind="Agent" text={job.agent_name ?? ''} />{/if}
			<Badge icon="datastore" kind="Datastore" text={job.target_name ?? ''} />
			{#if !job.enabled}<Badge text="Disabled" />{/if}
			<span class="clip">{job.source}</span>
			<span class="narrow inline-icon"><Icon name="runs" size={14} />{schedule(job.schedule_cron)}</span>
		</div>
	</div>
	{#if !compact}
		<div class="fb-row__col wide" style:width="130px"><Badge look="outline" kind="Type" text={jobTypes[job.job_type] ?? job.job_type} /></div>
		<div class="fb-row__col wide badges" style:width="130px"><LabelBadges labels={job.labels} /></div>
	{/if}
	<div class="fb-row__col wide inline-icon" style:width="150px" title={job.next_run_at ? `Next run ${dateTime(job.next_run_at)}` : ''}>
		<Icon name="runs" size={14} /><span class="fb-sr">Schedule:</span>{schedule(job.schedule_cron)}
	</div>
	<div class="fb-row__col right" style:width="100px" title={dateTime(job.last_run?.at)}>
		<span class="fb-sr">Last run:</span>
		{#if job.last_run}{#if bad}<span class="bad">{job.last_run.status}</span>{/if} {ago(job.last_run.at, clock.now)}{:else}never ran{/if}
	</div>
	{#if !compact}
		<div class="fb-row__col" style:width="28px">
			{#if can('jobs:run', 'jobs:write')}
				<details class="menu">
					<summary aria-label="Actions for {job.name}"><Icon name="more" /></summary>
					<div>
						{#if can('jobs:run')}<button type="button" onclick={run}>Run now</button>{/if}
						{#if can('jobs:write')}<button type="button" onclick={toggle}>{job.enabled ? 'Disable' : 'Enable'}</button>{/if}
					</div>
				</details>
			{/if}
		</div>
	{/if}
</li>
