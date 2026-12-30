<script lang="ts">
	import { can } from '#lib/api.ts';
	import { Live } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import Lines from './Lines.svelte';
	import type { JobState } from './payload.ts';
	let { job = $bindable() }: { job: JobState } = $props();
	const c = $derived(job.remote_config);
	// The select keeps the stored choice only once its options exist
	const remotes = new Live<{ id: string; name: string; backend: string; auth_method: string }[]>(() => '/remotes', ['remote']);
	const remote = $derived(remotes.data?.find((r) => r.id === c.remote_id));
	const roots: Record<string, [string, string]> = {
		s3: ['Buckets', 'bucket or bucket/prefix. Blank: every bucket the credential can see.'],
		azureblob: ['Containers', 'container or container/prefix. Blank: every container the credential can see.'],
		azurefiles: ['Shares', 'share or share/dir. Blank: every share the credential can see.'],
		smb: ['Shares', 'share or share/dir. Blank: every share the user can see, except those ending in $.'],
		sftp: ['Paths', 'srv/data for /srv/data. Blank: from /.'],
		ftp: ['Paths', 'pub/data for /pub/data. Blank: from /.'],
		webdav: ['Paths', "Below the remote's URL. Blank: everything."]
	};
	const [rootLabel, rootHint] = $derived(roots[remote?.backend ?? ''] ?? ['Roots', '']);
	const agentAuth = $derived(remote?.auth_method === 'agent');
</script>

<Loading of={remotes}>
	{#snippet children()}
		<label class="fb-field">Remote&nbsp;*
			<select class="fb-select" bind:value={c.remote_id} required>
				<option value="">Choose a remote</option>
				{#each remotes.data ?? [] as r (r.id)}<option value={r.id}>{r.name} ({r.backend})</option>{/each}
			</select>
			{#if remotes.data?.length === 0}<span class="fb-field__hint">No remotes yet. {#if can('remotes:write')}<a class="fb-link" href="/ui/sources/remotes/new">Add one</a> first.{/if}</span>{/if}
		</label>
		<p class="fb-field__hint">Read-only: nothing is ever written to the remote. Unchanged objects are reused in PBS on later runs.</p>
		<Lines bind:value={c.roots} label={rootLabel} rows={3} placeholder={'photos\narchive/2026'} hint={'One per line. ' + rootHint} />
		<div class="grid2">
			<Lines bind:value={c.include} label="Include" placeholder={'2026/*\n*.pdf'} hint="Globs below a root. * doesn't cross /." />
			<Lines bind:value={c.exclude} label="Exclude" placeholder={'tmp\n*.part'} hint="A pattern that matches a directory takes everything below it." />
		</div>
		{#if agentAuth}
			<label class="fb-field">Credential profile on the agent&nbsp;*<input class="fb-input" bind:value={c.profile} required placeholder="minio" /><span class="fb-field__hint">This remote keeps its credential on the agents.</span></label>
		{/if}
		<details class="advanced">
			<summary>Advanced</summary>
			<label class="fb-field">Snapshots
				<select class="fb-select" bind:value={c.split}><option value="single">One snapshot, a directory per root</option><option value="per_root">One snapshot per root</option></select>
			</label>
			<div class="grid2">
				<label class="fb-field">Snapshot group<input class="fb-input fb-input--mono" bind:value={c.backup_id} placeholder="remote-{remote?.name ?? 'name'}" /></label>
				{#if !agentAuth}<label class="fb-field">Credential profile on the agent<input class="fb-input" bind:value={c.profile} placeholder="minio" /><span class="fb-field__hint">Uses a credential kept on the agent instead of the remote's.</span></label>{/if}
			</div>
		</details>
	{/snippet}
</Loading>
