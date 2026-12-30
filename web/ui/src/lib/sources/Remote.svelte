<script lang="ts">
	import Check from '../jobform/Check.svelte';
	import Lines from '../jobform/Lines.svelte';
	import { hetzner, type Remote } from './payload.ts';
	let { s = $bindable() }: { s: Remote } = $props();
	const is = (...b: string[]) => b.includes(s.backend);
	// svelte-ignore state_referenced_locally
	const storedFor = s.has_secret ? s.backend : '';
	const keep = $derived(storedFor === s.backend ? 'Leave blank to keep the stored one' : '');
	const box = $derived(hetzner(s.user));
</script>

<div class="grid2">
	<label class="fb-field">Name&nbsp;*<input class="fb-input" bind:value={s.name} required placeholder="minio" /><span class="fb-field__hint">Snapshot groups start with remote-&lt;name&gt; unless the job says otherwise.</span></label>
	<label class="fb-field">Backend
		<select class="fb-select" bind:value={s.backend} disabled={s.jobs > 0}>
			<option value="s3">S3 (AWS, MinIO, Wasabi, Cloudflare R2, …)</option>
			<option value="azureblob">Azure Blob Storage</option>
			<option value="azurefiles">Azure Files</option>
			<option value="sftp">SFTP (also Hetzner Storage Box)</option>
			<option value="smb">SMB / CIFS</option>
			<option value="ftp">FTP / FTPS</option>
			<option value="webdav">WebDAV</option>
		</select>
		{#if s.jobs > 0}<span class="fb-field__hint">Can't change while jobs use the remote.</span>{/if}
	</label>
</div>

{#if is('s3')}
	<div class="grid2">
		<label class="fb-field">Provider
			<select class="fb-select" bind:value={s.provider}>
				<option value="">Detect (AWS without an endpoint, else Other)</option>
				<option value="AWS">AWS</option><option value="Minio">MinIO</option><option value="Wasabi">Wasabi</option><option value="Cloudflare">Cloudflare R2</option><option value="Other">Other</option>
			</select>
		</label>
		<label class="fb-field">Region<input class="fb-input" bind:value={s.region} placeholder="eu-north-1" /></label>
	</div>
{/if}
{#if is('azureblob', 'azurefiles')}
	<label class="fb-field">Storage account&nbsp;*<input class="fb-input" bind:value={s.account} required placeholder="contosobackup" /></label>
{/if}
{#if is('s3', 'azureblob', 'azurefiles')}
	<label class="fb-field">Endpoint<input class="fb-input fb-input--mono" bind:value={s.endpoint} placeholder="https://minio.example.com:9000" />
		<span class="fb-field__hint">Leave blank for {is('s3') ? 'AWS' : 'Azure'} itself. The credential is only ever sent here.</span></label>
{/if}
{#if is('s3')}<Check bind:checked={s.path_style} label="Path-style requests" desc="MinIO and most self-hosted S3 need this." />{/if}
{#if is('webdav')}
	<div class="grid2">
		<label class="fb-field">URL&nbsp;*<input class="fb-input fb-input--mono" type="url" bind:value={s.url} required placeholder="https://cloud.example.com/remote.php/dav/files/backup" /></label>
		<label class="fb-field">Vendor
			<select class="fb-select" bind:value={s.vendor}>
				<option value="other">Other</option><option value="nextcloud">Nextcloud</option><option value="owncloud">ownCloud</option><option value="infinitescale">ownCloud Infinite Scale</option>
				<option value="sharepoint">SharePoint</option><option value="sharepoint-ntlm">SharePoint (NTLM)</option><option value="fastmail">Fastmail</option><option value="rclone">rclone serve webdav</option>
			</select>
		</label>
	</div>
{/if}
{#if is('sftp', 'smb', 'ftp')}
	<div class="grid2">
		<label class="fb-field">Host&nbsp;*<input class="fb-input fb-input--mono" bind:value={s.host} required placeholder="nas.example.com" /></label>
		<label class="fb-field">Port<input class="fb-input" type="number" min="1" max="65535" bind:value={s.port} placeholder="Default" /></label>
	</div>
{/if}
{#if is('sftp', 'smb', 'ftp', 'webdav')}
	<div class="grid2">
		<label class="fb-field"><span>User{#if is('sftp', 'ftp')}&nbsp;*{/if}</span><input class="fb-input" autocomplete="off" bind:value={s.user} required={is('sftp', 'ftp')} />
			{#if is('sftp') && box && box.host !== s.host}<span class="fb-field__hint">Hetzner Storage Box? <button type="button" class="fb-link" onclick={() => Object.assign(s, box)}>Fill in its host and port</button></span>{/if}
		</label>
		{#if is('smb')}<label class="fb-field">Domain<input class="fb-input" bind:value={s.domain} placeholder="WORKGROUP" /></label>{/if}
		{#if is('ftp')}
			<label class="fb-field">TLS
				<select class="fb-select" bind:value={s.tls}>
					<option value="explicit">Explicit (AUTH TLS on port 21)</option><option value="implicit">Implicit (port 990)</option><option value="none">None: the password goes in clear text</option>
				</select>
				<span class="fb-field__hint">The agent has to trust the certificate. Self-signed ones are refused.</span>
			</label>
		{/if}
	</div>
{/if}
{#if is('sftp')}
	<Lines bind:value={s.known_hosts} label="Host keys" rows={3} required placeholder="ssh-ed25519 AAAAC3Nz…" hint="known_hosts lines. The agent only talks to a server it can verify. Get them with: ssh-keyscan -p <port> <host>" />
{/if}

<label class="fb-field">Credential
	<select class="fb-select" bind:value={s.auth_method}>
		<option value="stored">Sealed on the server, handed to the agent for each run</option>
		<option value="agent">Kept on the agents</option>
	</select>
	<span class="fb-field__hint">Read-only is enough: the agent never writes to the remote.</span>
</label>
{#if s.auth_method === 'agent'}
	<p class="small">The server holds no credential for this remote, so every job on it names a credential profile. Create one on the agent, with the same endpoint as this remote:<br />
		<code>fallbck-agent remote profile create --name &lt;name&gt; --backend {s.backend} --endpoint &lt;endpoint&gt; --ask-secret</code></p>
{:else}
	<div class="grid2">
		{#if is('s3')}
			{@const both = !!s.secrets.access_key_id || !!s.secrets.secret_access_key}
			<label class="fb-field">Access key ID<input class="fb-input fb-input--mono" autocomplete="off" bind:value={s.secrets.access_key_id} required={both} placeholder={keep} /></label>
			<label class="fb-field">Secret access key<input class="fb-input" type="password" autocomplete="new-password" bind:value={s.secrets.secret_access_key} required={both} placeholder={keep} /></label>
		{:else if is('azureblob', 'azurefiles')}
			<label class="fb-field">Account key<input class="fb-input" type="password" autocomplete="new-password" bind:value={s.secrets.account_key} placeholder={keep} /></label>
			<label class="fb-field">or SAS URL<input class="fb-input" type="password" autocomplete="new-password" bind:value={s.secrets.sas_url} placeholder={keep} /><span class="fb-field__hint">With read and list permissions.</span></label>
		{:else}
			<label class="fb-field">Password<input class="fb-input" type="password" autocomplete="new-password" bind:value={s.secrets.password} placeholder={keep} /></label>
			{#if is('sftp')}
				<label class="fb-field">or private key<textarea class="fb-input fb-input--mono" rows="3" autocomplete="off" bind:value={s.secrets.key_pem} placeholder={keep || '-----BEGIN OPENSSH PRIVATE KEY-----'}></textarea><span class="fb-field__hint">PEM or OpenSSH, unencrypted.</span></label>
			{:else if is('webdav')}
				<label class="fb-field">or bearer token<input class="fb-input" type="password" autocomplete="new-password" bind:value={s.secrets.bearer_token} placeholder={keep} /></label>
			{/if}
		{/if}
	</div>
{/if}
