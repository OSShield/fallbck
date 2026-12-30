<script lang="ts">
	import { can } from '#lib/api.ts';
	import { Live } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import Check from './Check.svelte';
	import Lines from './Lines.svelte';
	import type { JobState } from './payload.ts';
	let { job = $bindable(), provider = $bindable() }: { job: JobState; provider: string } = $props();
	const c = $derived(job.vcs_config);
	// Until the list is in, the provider is unknown and saving would drop its fields
	const connections = new Live<{ id: string; name: string; provider: string; base_url: string; auth_type: string }[]>(() => '/vcs/connections', ['connection']);
	const conn = $derived(connections.data?.find((x) => x.id === c.connection_id));
	$effect(() => {
		provider = conn?.provider ?? '';
	});
	const names: Record<string, string> = { gitlab: 'GitLab', github: 'GitHub', git: 'git' };
	const gitlab = $derived(provider === 'gitlab');
	const github = $derived(provider === 'github');
	// A GitHub App has no user of its own: no stars, no gists
	const user = $derived(github && conn?.auth_type !== 'github_app');
</script>

<Loading of={connections}>
	{#snippet children()}
		<label class="fb-field">Connection&nbsp;*
			<select class="fb-select" bind:value={c.connection_id} required>
				<option value="">Choose a connection</option>
				{#each connections.data ?? [] as x (x.id)}<option value={x.id}>{x.name} ({names[x.provider] ?? x.provider}, {x.base_url})</option>{/each}
			</select>
			{#if connections.data?.length === 0}<span class="fb-field__hint">No connections yet. {#if can('connections:write')}<a class="fb-link" href="/ui/sources/git/new">Add one</a> first.{/if}</span>{/if}
		</label>
		<p class="fb-field__hint">The agent keeps a mirror of every repository and fetches only what changed. Needs git 2.31 or newer on the agent, and git-lfs for LFS.</p>

		{#if gitlab || github}
			<div class="grid2">
				<Lines bind:value={c.groups} label={gitlab ? 'Groups' : 'Owners'} rows={3} placeholder={gitlab ? 'platform\ndata/pipelines' : 'octo-org'}
					hint={gitlab ? 'Full paths. Blank: every project the token can see (not on gitlab.com).' : "Organizations or users. The token's own login includes its private repositories."} />
				<Lines bind:value={c.exclude} label="Exclude" rows={3} placeholder={'platform/sandbox\n*/playground-*'} hint={gitlab ? 'Project or group path patterns. A group takes everything below it.' : 'Globs on owner/name.'} />
			</div>
			{#if gitlab}<Check bind:checked={c.include_subgroups} label="Include subgroups" />{/if}
			<Check bind:checked={c.archived} label="Include archived projects" />
			<Check bind:checked={c.forks} label="Include forks" />
			{#if user}<Check bind:checked={c.starred} label="Every repository the token's user has starred" />{/if}
		{/if}
		{#if provider && !gitlab}
			<Lines bind:value={c.repositories} label={github ? 'Repositories' : 'Repository URLs'} rows={3} required={!github}
				placeholder={github ? 'https://github.com/owner/name' : 'https://git.example.com/team/app.git'} hint={github ? 'Optional. One URL per line.' : 'HTTPS, one per line, below the connection URL.'} />
		{/if}

		<details class="advanced">
			<summary>Advanced</summary>
			<Check bind:checked={c.workloads.lfs} label="Git LFS objects" />
			{#if gitlab || github}<Check bind:checked={c.workloads.wiki} label="Wikis" />{/if}
			{#if github}<Check bind:checked={c.workloads.metadata} label="Issues, pull requests, comments and releases" desc="Saved as JSON." />{/if}
			{#if user}
				<h3>Gists</h3>
				<Check bind:checked={c.gists.own} label="Every gist of the token's user" desc="Secret ones included." />
				<Check bind:checked={c.gists.starred} label="Starred gists" />
				<div class="grid2">
					<Lines bind:value={c.gists.users} label="Public gists of these users" placeholder="octocat" />
					<Lines bind:value={c.gists.ids} label="Gists by ID or URL" placeholder="https://gist.github.com/octocat/6cad3268" />
				</div>
			{/if}
			<div class="grid3">
				{#if gitlab || github}
					<label class="fb-field">Skip repositories over (GB)
						<input class="fb-input" type="number" min="0" step="0.1" placeholder="No limit"
							bind:value={() => (c.max_repo_size ? +(c.max_repo_size / 2 ** 30).toFixed(2) : null), (gb) => (c.max_repo_size = Math.round((Number(gb) || 0) * 2 ** 30))} />
						<span class="fb-field__hint">LFS objects don't count.</span>
					</label>
				{/if}
				<label class="fb-field">Repositories at once<input class="fb-input" type="number" min="1" max="32" bind:value={() => c.concurrency || null, (v) => (c.concurrency = Number(v) || 0)} placeholder="4" /></label>
				<label class="fb-field">Snapshot group<input class="fb-input fb-input--mono" bind:value={c.backup_id} placeholder="vcs-{conn?.name ?? 'name'}" /></label>
				<label class="fb-field">Credential profile on the agent<input class="fb-input" bind:value={c.profile} placeholder="gitlab-internal" /><span class="fb-field__hint">Uses a token kept on the agent instead of the connection's.</span></label>
			</div>
		</details>
	{/snippet}
</Loading>
