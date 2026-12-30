<script lang="ts">
	import Check from '../jobform/Check.svelte';
	import { isApp, type Git } from './payload.ts';
	let { s = $bindable() }: { s: Git } = $props();
	const app = $derived(isApp(s));
	// svelte-ignore state_referenced_locally
	const stored = { app: s.has_token && isApp(s), token: s.has_token && !isApp(s), expiry: s.token_expires };
	const url = $derived(
		({ gitlab: ['GitLab URL', 'https://gitlab.example.com'], github: ['GitHub URL', 'https://github.com'], git: ['Base URL', 'https://git.example.com/team'] } as Record<string, string[]>)[s.provider]
	);
</script>

<div class="grid2">
	<label class="fb-field">Name&nbsp;*<input class="fb-input" bind:value={s.name} required placeholder="gitlab" /><span class="fb-field__hint">The snapshot group is vcs-&lt;name&gt; unless the job says otherwise.</span></label>
	<label class="fb-field">Provider
		<select class="fb-select" bind:value={s.provider} disabled={s.jobs > 0}>
			<option value="gitlab">GitLab</option><option value="github">GitHub</option><option value="git">Plain git</option>
		</select>
		<span class="fb-field__hint">{s.jobs > 0 ? "Can't change while jobs use the connection." : s.provider === 'git' ? 'Jobs list their repositories by URL.' : 'Jobs can find repositories through the API.'}</span>
	</label>
</div>
<label class="fb-field"><span>{url[0]}&nbsp;*</span><input class="fb-input fb-input--mono" type="url" pattern="https://.*" title="An https:// URL" bind:value={s.base_url} required placeholder={url[1]} />
	<span class="fb-field__hint">HTTPS only. The token is only ever sent here.{#if s.provider === 'git'}{' '}Every repository of the jobs has to be below it.{/if}</span></label>
{#if s.provider === 'github'}
	<label class="fb-field">Sign in with
		<select class="fb-select" bind:value={s.auth_type}>
			<option value="token">Access token</option><option value="github_app">GitHub App (not tied to a user, higher rate limit)</option>
		</select>
	</label>
{/if}
{#if app}
	<p class="small">Create a GitHub App with read access to Contents and Metadata, plus Issues and Pull requests if jobs back those up. Install it on the organizations and generate a private key. The server makes a token for each run, so it needs to reach the GitHub API. Starred repositories and gists belong to a user, so an App can't back them up.</p>
	<div class="grid2">
		<label class="fb-field">App ID&nbsp;*<input class="fb-input" type="number" min="1" bind:value={s.app_id} required /></label>
		<label class="fb-field">Installation ID&nbsp;*<input class="fb-input" type="number" min="1" bind:value={s.installation_id} required /><span class="fb-field__hint">The number at the end of the installation's settings URL.</span></label>
	</div>
	<label class="fb-field">Private key (PEM)
		<textarea class="fb-input fb-input--mono" rows="4" autocomplete="off" bind:value={s.app_key} placeholder={stored.app ? 'Leave blank to keep the stored key' : '-----BEGIN RSA PRIVATE KEY-----'}></textarea>
		<span class="fb-field__hint">Sealed on the server and never shown again. To keep it on the agent instead, leave this out and use <code>fallbck-agent vcs profile create --auth github_app</code>.</span>
	</label>
{:else}
	{#if s.provider === 'gitlab'}
		<p class="small">Use a group, project or personal access token with the <code>read_api</code> and <code>read_repository</code> scopes. A job that names no groups needs an administrator's token to see every project.</p>
	{:else if s.provider === 'github'}
		<p class="small">A classic token needs <code>repo</code>, <code>read:org</code> and <code>gist</code>. A fine-grained one needs read access to Contents, Metadata, Issues and Pull requests. Starred repositories and own gists are those of the token's user.</p>
	{/if}
	<div class="grid2">
		<label class="fb-field">Access token
			<input class="fb-input" type="password" autocomplete="new-password" disabled={s.clear_token} placeholder={stored.token ? 'Leave blank to keep the stored token' : ''}
				bind:value={s.token} oninput={() => { if (s.token_expires === stored.expiry) s.token_expires = ''; }} />
			<span class="fb-field__hint">Sealed on the server and handed to the agent for each run. Leave it out for public repositories, or to keep it on the agent with <code>fallbck-agent vcs profile create</code>.</span>
		</label>
		<label class="fb-field">Token expires<input class="fb-input" type="date" bind:value={s.token_expires} disabled={s.clear_token} />
			<span class="fb-field__hint">{s.provider === 'git' ? 'You get a warning 30 days before.' : 'Testing the connection fills this in.'}</span></label>
	</div>
	{#if stored.token}<Check bind:checked={s.clear_token} label="Remove the stored token" />{/if}
{/if}
<details class="advanced">
	<summary>Advanced</summary>
	<label class="fb-field">CA bundle (PEM)<textarea class="fb-input fb-input--mono" rows="4" bind:value={s.ca_pem} placeholder="-----BEGIN CERTIFICATE-----"></textarea>
		<span class="fb-field__hint">For a server with a certificate from a private CA.</span></label>
</details>
