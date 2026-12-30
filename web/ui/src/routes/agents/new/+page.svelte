<!-- Add agent: pick a platform, mint a single-use token, show the commands, wait for the enrollment -->
<script lang="ts">
	import { replaceState } from '$app/navigation';
	import { page } from '$app/state';
	import { api, ApiError, capabilities } from '#lib/api.ts';
	import ErrorBox from '#lib/ErrorBox.svelte';
	import { dateTime, labelText, parseLabels } from '#lib/format.ts';
	import { install, platforms, type Platform } from '#lib/install.ts';
	import Check from '#lib/jobform/Check.svelte';
	import { Live, lists, notify } from '#lib/live.svelte.ts';

	interface Token { id: string; raw_token?: string; expires_at: string; agent_id?: string; agent_hostname?: string }

	const q = page.url.searchParams;
	let platform = $state((q.get('platform') ?? 'debian') as Platform);
	let db = $state(q.get('db') === '1');
	let labelsOn = $state(false);
	let labels = $state('');
	// The raw token only exists in this page's memory; after a reload the page just keeps waiting
	let minted = $state<Token>();
	let tokenId = $state(q.get('token') ?? '');
	let error = $state<ApiError>();
	let busy = $state(false);

	// Agent writes come in as live events; each one checks whether the token was used
	const token = new Live<Token>(() => (tokenId ? `/tokens/${tokenId}` : null), ['agent']);
	const used = $derived(token.data?.agent_id ? token.data : undefined);
	const agent = $derived(used && lists.agents.data?.find((a) => a.id === used.agent_id));
	const raw = $derived(minted?.id === tokenId ? minted.raw_token : undefined);
	const sections = $derived(install(platform, db, page.url.origin, raw ?? 'XXXX-XXXX-XXXX-XXXX'));

	const remember = () => {
		const u = new URL(page.url.href);
		u.search = new URLSearchParams({ platform, ...(db && { db: '1' }), ...(tokenId && { token: tokenId }) }).toString();
		replaceState(u, {});
	};

	async function generate() {
		[busy, error] = [true, undefined];
		try {
			minted = await api<Token>('/tokens', {
				method: 'POST',
				body: { name: `Add agent ${platform} ${new Date().toISOString().slice(0, 19)}`, max_uses: 1, expires_at: new Date(Date.now() + 24 * 3600e3), labels: labelsOn ? parseLabels(labels) : {} }
			});
			tokenId = minted.id;
			remember();
		} catch (e) {
			error = e as ApiError;
		}
		busy = false;
	}

	async function copy(text: string) {
		try {
			await navigator.clipboard.writeText(text);
			notify('Copied');
		} catch {
			notify("The browser didn't allow copying; select the text instead", { error: true });
		}
	}
</script>

<svelte:head><title>Add an agent | FallBCK</title></svelte:head>
<div class="head detail"><div>
	<h1><a class="fb-link" href="/ui/agents">Agents</a> / <strong>Add an agent</strong></h1>
	<p>Install the agent on the machine you want to back up. It enrolls with a single-use token and dials out to this server, so no ports need to be opened towards it.</p>
</div></div>

<div class="jobform">
	<section>
		<h2 class="fb-display"><span class="fb-muted">1 ·</span> Where will it run?</h2>
		<div class="fb-choices">
			{#each platforms as [id, name, desc] (id)}
				<button type="button" class="fb-choice" aria-pressed={platform === id} onclick={() => { platform = id; remember(); }}>
					<strong>{name}</strong><small>{desc}</small>
				</button>
			{/each}
		</div>
		{#if platform !== 'kubernetes'}
			<Check bind:checked={() => db, (v) => { db = v; remember(); }} label="It backs up databases"
				desc={platform === 'windows' ? 'Adds the SQL Server login the agent needs.' : platform === 'docker' ? 'Uses the image with the database client tools.' : 'Adds the database client tools to install.'} />
		{/if}
		<Check bind:checked={labelsOn} label="Give this agent labels" desc="Labels limit who can see and use the agent. Its new jobs start with the same labels.">
			<label class="fb-field">Labels
				<input class="fb-input" bind:value={labels} oninput={() => { if (tokenId) { minted = undefined; tokenId = ''; remember(); } }} placeholder="team=web env=prod" />
				<span class="fb-field__hint">key=value, separated by spaces. They're built into the token, so set them before you generate it.</span>
			</label>
		</Check>
	</section>

	<section>
		<h2 class="fb-display"><span class="fb-muted">2 ·</span> Install and enroll</h2>
		{#each sections.filter((s) => !s.alt) as s (s.title)}{@render block(s)}{/each}
		{#if error}<ErrorBox {error} />{/if}
		{#if raw}
			<p class="fb-muted">The token is single use and expires {dateTime(minted!.expires_at)}. <button type="button" class="fb-link" onclick={generate} disabled={busy}>Make a new token</button></p>
		{:else}
			<div class="row">
				<button type="button" class="fb-btn fb-btn--primary" onclick={generate} disabled={busy}>Generate token</button>
				<span class="fb-muted">{tokenId && !used ? "A reload hides the token. Make a new one to see the commands again, or keep waiting below." : 'Fills in the commands. The token is single use and expires after 24 hours.'}</span>
			</div>
		{/if}
		<details class="advanced">
			<summary>Install by hand, or check it</summary>
			{#each sections.filter((s) => s.alt) as s (s.title)}{@render block(s)}{/each}
		</details>
	</section>

	<section>
		<h2 class="fb-display"><span class="fb-muted">3 ·</span> Connect</h2>
		{#if !tokenId}
			<p class="fb-muted">Generate a token in step 2 and run the commands. This page then waits for the agent and updates by itself.</p>
		{:else if token.error?.status === 404}
			<p>This token no longer exists: it expired or was revoked. Make a new one in step 2.</p>
		{:else if !used}
			<div>
				<strong>Waiting for the agent to enroll…</strong>
				<p class="fb-muted">This page updates by itself. You can leave and come back; the agent shows up under Agents either way.</p>
				<ol class="fb-muted">
					<li>The agent contacts the server and uses the token.</li>
					<li>The server gives it its own job queue and credentials.</li>
					<li>The agent reports what it can back up.</li>
				</ol>
				<button type="button" class="fb-btn" onclick={() => token.reload()}>Check now</button>
			</div>
		{:else}
			<div>
				<strong>{agent?.hostname ?? used.agent_hostname} enrolled</strong>
				{#if agent}
					<p class="fb-muted">{[agent.os, agent.arch, agent.version && `fallbck-agent ${agent.version}`].filter(Boolean).join(' · ')}</p>
					<p>Can back up: {capabilities(agent).map((c) => c[1]).join(', ') || 'waiting for its first report…'}</p>
					{#if Object.keys(agent.labels ?? {}).length}<p class="fb-muted">Labels: {Object.entries(agent.labels ?? {}).map(labelText).join(' ')}</p>{/if}
				{/if}
			</div>
			<div class="row">
				{#if agent}<a class="fb-btn fb-btn--primary" href="/ui/jobs/new?agent={agent.id}">Create its first backup job</a>{/if}
				<a class="fb-btn" href="/ui/agents/new" data-sveltekit-reload>Add another agent</a>
				<a class="fb-btn" href="/ui/agents">Go to agents</a>
			</div>
		{/if}
	</section>
</div>

{#snippet block(s: { title: string; text?: string; code: string })}
	<div>
		<h3>{s.title}</h3>
		{#if s.text}<p class="fb-muted">{s.text}</p>{/if}
		<div class="fb-code">
			<div class="fb-code__bar"><span>{platform === 'windows' ? 'PowerShell' : platform === 'docker' && s.code.startsWith('services:') ? 'docker-compose.yml' : 'shell'}</span>
				<button type="button" class="fb-code__copy" onclick={() => copy(s.code)} disabled={!raw && s.code.includes('XXXX-')}>Copy</button></div>
			<pre>{s.code}</pre>
		</div>
	</div>
{/snippet}
