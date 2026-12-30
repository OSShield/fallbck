<script lang="ts">
	import type { Tenant } from './payload.ts';
	let { s = $bindable() }: { s: Tenant } = $props();
	// svelte-ignore state_referenced_locally
	const storedExpiry = s.secret_expires;
</script>

<details class="advanced" open={!s.id}>
	<summary>Set up the app in Microsoft Entra</summary>
	<ol class="small">
		<li>In <a class="fb-link" href="https://entra.microsoft.com" target="_blank" rel="noopener">Microsoft Entra</a>, make a new app registration: single tenant, no redirect URI.</li>
		<li>Under API permissions, add the Microsoft Graph <strong>application</strong> permissions below and grant admin consent. They're all read-only.</li>
		<li>Under Certificates &amp; secrets, upload a certificate or create a client secret.</li>
	</ol>
	<p><code>User.Read.All Group.Read.All Directory.Read.All Policy.Read.All Application.Read.All Organization.Read.All MailboxFolder.Read.All MailboxItem.Read.All MailboxItem.Export.All MailboxSettings.Read Mail.Read Calendars.Read Contacts.Read Files.Read.All Sites.Read.All ChannelMessage.Read.All Team.ReadBasic.All Channel.ReadBasic.All</code></p>
</details>
<label class="fb-field">Name&nbsp;*<input class="fb-input" bind:value={s.name} required placeholder="Contoso" /><span class="fb-field__hint">Snapshot groups start with m365-&lt;name&gt; unless the job says otherwise.</span></label>
<div class="grid2">
	<label class="fb-field">Directory (tenant) ID or verified domain&nbsp;*<input class="fb-input fb-input--mono" bind:value={s.tenant_id} required placeholder="contoso.onmicrosoft.com" /></label>
	<label class="fb-field">Application (client) ID&nbsp;*<input class="fb-input fb-input--mono" bind:value={s.client_id} required placeholder="11111111-2222-3333-4444-555555555555" /></label>
</div>
<label class="fb-field">Sign in with
	<select class="fb-select" bind:value={s.auth_method}>
		<option value="secret">Client secret</option>
		<option value="certificate">Certificate (recommended by Microsoft)</option>
		<option value="agent">A credential kept on the agents</option>
	</select>
</label>
{#if s.auth_method === 'secret'}
	<div class="grid2">
		<label class="fb-field"><span>Client secret value{#if !s.has_secret}&nbsp;*{/if}</span>
			<input class="fb-input" type="password" autocomplete="new-password" required={!s.has_secret} placeholder={s.has_secret ? 'Leave blank to keep the stored secret' : ''}
				bind:value={s.secret} oninput={() => { if (s.secret_expires === storedExpiry) s.secret_expires = ''; }} />
			<span class="fb-field__hint">Sealed on the server and handed to the agent for each run. It's never shown again.</span>
		</label>
		<!-- Without a date the server keeps the old secret's -->
		<label class="fb-field"><span>Secret expires{#if storedExpiry && s.secret}&nbsp;*{/if}</span>
			<input class="fb-input" type="date" bind:value={s.secret_expires} required={!!storedExpiry && !!s.secret} />
			<span class="fb-field__hint">You get a warning 30 days before.</span>
		</label>
	</div>
{:else if s.auth_method === 'certificate'}
	{@const need = !s.has_certificate || !!s.certificate_pem || !!s.key_pem}
	<div class="grid2">
		<label class="fb-field"><span>Certificate (PEM){#if need}&nbsp;*{/if}</span>
			<textarea class="fb-input fb-input--mono" rows="4" bind:value={s.certificate_pem} required={need} placeholder={s.has_certificate ? 'Leave blank to keep the stored certificate' : '-----BEGIN CERTIFICATE-----'}></textarea>
			<span class="fb-field__hint">The one you uploaded to the app. The expiry date is read from it.</span>
		</label>
		<label class="fb-field"><span>Private key (PEM){#if need}&nbsp;*{/if}</span>
			<textarea class="fb-input fb-input--mono" rows="4" autocomplete="off" bind:value={s.key_pem} required={need} placeholder={s.has_certificate ? 'Leave blank to keep the stored key' : '-----BEGIN PRIVATE KEY-----'}></textarea>
			<span class="fb-field__hint">RSA, unencrypted. Sealed on the server.</span>
		</label>
	</div>
{:else}
	<p class="small">The server holds no credential for this tenant, so every job on it names a credential profile. Create one on the agent, with the same tenant and client ID as above:<br />
		<code>fallbck-agent m365 profile create --name &lt;name&gt; --tenant-id &lt;tenant id&gt; --client-id &lt;client id&gt; --ask-secret</code><br />
		For a certificate, use <code>--auth certificate --cert-file … --key-file …</code> instead of <code>--ask-secret</code>.</p>
{/if}
