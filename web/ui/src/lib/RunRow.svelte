<script module lang="ts">
	import type { Run } from './api';

	export const active = (r: { status: string }) => ['pending', 'running', 'cancelling'].includes(r.status);

	export const runTime = (r: Run, now: number) =>
		r.start_time && (r.end_time || active(r)) ? duration((r.end_time ? Date.parse(r.end_time) : now) - Date.parse(r.start_time)) : '–';

	/** Finished units of a running backup in percent, when it has more than one */
	export function percent(r: Run): number | undefined {
		const items = Object.values(r.progress?.items ?? {});
		if (!active(r) || items.length < 2) return;
		return Math.round((100 * items.filter((i) => !['running', 'pending'].includes(i.status)).length) / items.length);
	}

	/** Progress of a run says "starting" in its phase only, errors can be many lines */
	const firstLine = (s: string) => s.split('\n')[0];
</script>

<script lang="ts">
	import Badge from './Badge.svelte';
	import { ago, bytes, dateTime, duration } from './format';
	import { clock } from './live.svelte';
	import Status from './Status.svelte';

	// wide: with the data and duration columns. job: the run is shown among other jobs' runs.
	let { run, wide = false, job = true }: { run: Run; wide?: boolean; job?: boolean } = $props();
	const pct = $derived(percent(run));
</script>

<li class="fb-row">
	<div class="fb-row__status">
		<Status status={run.status} />
		{#if pct !== undefined}<span class="pct">{pct}%</span>{/if}
	</div>
	<div class="fb-row__main">
		<a class="fb-row__title" href="/ui/runs/{run.id}">{#if job}{run.job_name} <span class="num">#{run.number}</span>{:else}#{run.number}{/if}</a>
		<div class="fb-row__meta">
			{#if run.trigger === 'manual'}<Badge icon="manual" look="manual" text={run.triggered_by ? `Manual · ${run.triggered_by}` : 'Manual'} />
			{:else if run.trigger}<Badge icon="runs" look="scheduled" text="Scheduled" />{/if}
			{#if job}
				<Badge icon="agent" kind="Agent" text={run.agent_name} />
				<Badge icon="datastore" kind="Datastore" text={[run.target_name, run.target_namespace].filter(Boolean).join('/')} />
			{/if}
			{#if active(run)}<span>{run.progress?.phase}</span>
			{:else if run.error_message}<span class="clip {run.status === 'failed' ? 'bad' : 'warn'}">{firstLine(run.error_message)}</span>
			{:else if run.bytes_scanned && !wide}<span>{bytes(run.bytes_scanned)} scanned · {bytes(run.bytes_uploaded)} new</span>
			{:else if run.dedup_ratio > 1}<span>{run.dedup_ratio.toFixed(run.dedup_ratio < 10 ? 1 : 0)}× dedup</span>{/if}
		</div>
	</div>
	{#if wide}
		<div class="fb-row__col wide" style:width="160px">
			<span class="fb-sr">Data:</span>
			{run.bytes_scanned ? `${bytes(run.bytes_scanned)} · ${bytes(run.bytes_uploaded)} new` : '–'}
		</div>
	{/if}
	<div class="fb-row__col wide right fb-mono" style:width="80px"><span class="fb-sr">Duration:</span> {runTime(run, clock.now)}</div>
	<time class="fb-row__col right" style:width="90px" datetime={run.created_at} title={dateTime(run.created_at)}>
		<span class="fb-sr">Started:</span> {active(run) ? 'now' : ago(run.created_at, clock.now)}
	</time>
</li>
