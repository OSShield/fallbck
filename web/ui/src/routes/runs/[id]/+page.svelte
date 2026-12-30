<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { api, can, runJob, type Run } from '#lib/api.ts';
	import Blocks from '#lib/Blocks.svelte';
	import { listsUnits, runBlocks, type Block } from '#lib/details.ts';
	import { bytes, clockTime, dateTime, duration, zone } from '#lib/format.ts';
	import { act, clock, Live, notify } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import { active, runTime } from '#lib/RunRow.svelte';
	import Status, { statusClass, statusLabel } from '#lib/Status.svelte';

	const id = $derived(page.params.id!);
	const run = new Live<Run>(() => `/runs/${id}`, ['run', 'progress'], () => id);

	// A step lasts until the next one starts, or the run ends
	const steps = $derived.by(() => {
		const r = run.data;
		const all = r?.progress?.steps ?? [];
		return all.map((s, i) => {
			const last = i === all.length - 1;
			const end = last ? (r!.end_time ? Date.parse(r!.end_time) : clock.now) : Date.parse(all[i + 1].started_at);
			return { name: s.name, last, time: duration(end - Date.parse(s.started_at)), status: last ? r!.status : 'completed' };
		});
	});

	const units = $derived.by((): Block[] => {
		const r = run.data;
		const items = Object.entries(r?.progress?.items ?? {});
		if (!r || !items.length || (!active(r) && listsUnits(r.details))) return [];
		const done = items.filter(([, i]) => ['completed', 'skipped'].includes(i.status)).length;
		return [{
			title: `Items (${done} of ${items.length} done)`,
			note: active(r) ? undefined : "The last state the agent reported before the run ended. Items that succeeded are in PBS and can be restored; waiting and running ones didn't finish.",
			table: {
				head: ['Item', 'Status', 'Mode', 'Uploaded', 'Detail'],
				rows: items.map(([key, i]) => [i.name || key, { status: i.status }, i.mode || '–', i.bytes_uploaded ? bytes(i.bytes_uploaded) : '–', i.error ? { bad: i.error.split('\n')[0] } : i.note || '–'])
			}
		}];
	});

	const rerun = (r: Run) =>
		act(async () => {
			const started = await runJob(r.job_id);
			notify(`${r.job_name} started`);
			await goto(`/ui/runs/${started.id}`);
		});
	const cancel = (r: Run) =>
		confirm(`Cancel ${r.job_name} #${r.number}? The agent stops uploading and the run is marked as cancelled.`) &&
		act(async () => {
			await api(`/runs/${r.id}/cancel`, { method: 'POST' });
			notify('Cancelling the run');
		});
	function download(r: Run) {
		const a = Object.assign(document.createElement('a'), {
			href: URL.createObjectURL(new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' })),
			download: `run-${r.number}.json`
		});
		a.click();
		setTimeout(() => URL.revokeObjectURL(a.href), 1000);
	}
</script>

<svelte:head><title>{run.data ? `${run.data.job_name} #${run.data.number}` : 'Run'} | FallBCK</title></svelte:head>
<Loading of={run}>
	{#snippet children(r)}
		{@const archives = (r.details?.archives ?? []).map((a: { name: string }) => a.name)}
		<div class="head">
			<div>
				<div class="crumbs"><a class="fb-link" href="/ui/jobs">Jobs</a> / <a class="fb-link" href="/ui/jobs/{r.job_id}">{r.job_name}</a> / <a class="fb-link" href="/ui/jobs/{r.job_id}?tab=runs">Runs</a></div>
				<h1 class="fb-display"><Status status={r.status} size={22} /> <span>{r.job_name} <span class="num">#{r.number}</span></span></h1>
			</div>
			<div class="actions">
				<button type="button" class="fb-btn" onclick={() => download(r)}>Download JSON</button>
				{#if can('jobs:run')}
					{#if ['pending', 'running'].includes(r.status)}<button type="button" class="fb-btn fb-btn--danger" onclick={() => cancel(r)}>Cancel run</button>
					{:else if !active(r)}<button type="button" class="fb-btn" onclick={() => rerun(r)}>Re-run</button>{/if}
				{/if}
			</div>
		</div>

		<dl class="fb-frame summary">
			<div><dt>Status</dt><dd class={statusClass(r.status)}>{statusLabel(r.status)}</dd></div>
			<div><dt>Triggered</dt><dd title={dateTime(r.created_at)}>{r.trigger === 'manual' ? r.triggered_by || 'Manual' : r.trigger ? 'Schedule' : 'Started'} · {new Date(r.start_time ?? r.created_at).toLocaleDateString(undefined, { day: 'numeric', month: 'short', ...zone })} {clockTime(r.start_time ?? r.created_at)}</dd></div>
			<div><dt>Duration</dt><dd>{runTime(r, clock.now)}</dd></div>
			<div><dt>Scanned</dt><dd>{r.bytes_scanned ? bytes(r.bytes_scanned) : '–'}</dd></div>
			<div><dt>Uploaded</dt><dd>{r.bytes_scanned ? bytes(r.bytes_uploaded) : '–'}</dd></div>
			<div><dt>Deduplication</dt><dd>{r.bytes_scanned && r.dedup_ratio ? r.dedup_ratio.toFixed(r.dedup_ratio < 10 ? 1 : 0) + '×' : '–'}</dd></div>
		</dl>

		<div class="cols">
			<div class="col">
				{#if r.error_message}
					<section class="fb-alert fb-alert--{r.status === 'failed' ? 'danger' : r.status === 'cancelled' ? 'info' : 'warning'}">
						<div class="grow"><strong>{r.status === 'failed' ? 'The run failed' : r.status === 'partial' ? 'Some parts failed' : statusLabel(r.status)}</strong><pre>{r.error_message}</pre></div>
					</section>
				{/if}
				{#if steps.length || active(r) || r.log_tail}
					<section class="fb-code steps" aria-label="Steps">
						<div class="fb-code__bar">
							<div><strong>Backup</strong><br />{active(r) ? `Running for ${runTime(r, clock.now)}` : `${statusLabel(r.status)} ${dateTime(r.end_time)}`}</div>
						</div>
						<ol>
							{#each steps as s (s.name)}
								<li>
									<div class="fb-step"><Status status={s.status} /><span class="grow">{s.name}</span><span class="fb-step__time">{s.time}</span></div>
									{#if s.last && active(r) && r.progress?.phase}<div class="fb-log">{r.progress.phase}</div>{/if}
								</li>
							{:else}
								{#if active(r)}<li><div class="fb-step"><Status status={r.status} />{r.progress?.phase || 'Waiting for the agent'}</div></li>{/if}
							{/each}
						</ol>
						{#if r.log_tail}
							<details open={r.status === 'failed'}><summary class="fb-step">Agent log from the end of the run</summary><pre class="fb-log">{r.log_tail}</pre></details>
						{/if}
					</section>
				{/if}
				<Blocks blocks={[...units, ...runBlocks(r.details)]} />
			</div>
			<aside>
				<h2 class="fb-display">Snapshot</h2>
				<dl class="about">
					<dt>Agent</dt><dd>{#if can('agents:read')}<a class="fb-link" href="/ui/agents/{r.agent_id}">{r.agent_name}</a>{:else}{r.agent_name}{/if}</dd>
					<dt>Datastore</dt><dd>{[r.target_name, r.target_namespace].filter(Boolean).join(' / ')}</dd>
					<dt>Snapshot</dt><dd>{#if r.pbs_snapshot_id}<code>{r.pbs_snapshot_id}</code>{:else}None{active(r) ? ' yet' : ''}{/if}</dd>
					{#if archives.length}<dt>Archives</dt><dd>{archives.join(', ')}</dd>{/if}
					<dt>Encrypted</dt><dd>{#if r.key_fingerprint}Yes · key <code>{r.key_fingerprint.replaceAll(':', '').slice(0, 12)}</code>{:else}No{/if}</dd>
				</dl>
				{#if r.pbs_snapshot_id}<p class="rule">Restore this snapshot from the PBS UI.</p>{/if}
			</aside>
		</div>
	{/snippet}
</Loading>
