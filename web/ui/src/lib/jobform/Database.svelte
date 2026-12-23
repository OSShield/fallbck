<script lang="ts">
	import type { Agent } from '#lib/api.ts';
	import Check from './Check.svelte';
	import Lines from './Lines.svelte';
	import type { JobState } from './payload.ts';
	let { job = $bindable(), agent }: { job: JobState; agent?: Agent } = $props();

	const d = $derived(job.db_config);
	const names: Record<string, string> = { postgres: 'PostgreSQL', mysql: 'MySQL / MariaDB', mongodb: 'MongoDB', mssql: 'SQL Server' };
	const ports: Record<string, string> = { postgres: '5432', mysql: '3306', mongodb: '27017', mssql: '1433' };
	const cluster = $derived(agent?.agent_type === 'kubernetes');
	// A cluster agent dumps from a pod (no SQL Server); a host agent offers what it found
	const engines = $derived.by(() => {
		const all = Object.keys(names);
		const found = !cluster && agent?.db_engines?.length ? all.filter((e) => agent.db_engines!.includes(e)) : all.filter((e) => e !== 'mssql');
		return found.includes(d.engine) ? found : [...found, d.engine];
	});
	const profiles = $derived((agent?.inventory?.profiles ?? []).filter((p) => !p.engine || p.engine === d.engine));
	const mssql = $derived(d.engine === 'mssql');
	let filtering = $state<boolean>();
</script>

<div class="grid3">
	<label class="fb-field">Engine&nbsp;*
		<select class="fb-select" bind:value={d.engine}>{#each engines as e (e)}<option value={e}>{names[e] ?? e}</option>{/each}</select>
	</label>
	<label class="fb-field">Host{cluster ? '' : ' *'}
		<input class="fb-input" bind:value={d.host} required={!cluster} placeholder={mssql ? 'sql01 or sql01\\instance' : 'db01.internal or a socket path'} />
		{#if cluster}<span class="fb-field__hint">Optional when a Service is given.</span>{/if}
	</label>
	<label class="fb-field">Port<input class="fb-input" type="number" min="1" max="65535" bind:value={() => d.port || null, (v) => (d.port = Number(v) || 0)} placeholder={ports[d.engine]} /></label>
</div>

{#if cluster}
	<fieldset class="group">
		<legend>In the cluster</legend>
		<p class="fb-field__hint">The dump runs in a pod in this namespace, on the engine's own image.</p>
		<div class="grid3">
			<label class="fb-field">Namespace&nbsp;*<input class="fb-input fb-input--mono" bind:value={d.kubernetes.namespace} required pattern={'[a-z0-9]([-a-z0-9]*[a-z0-9])?'} placeholder="clusterdb" /></label>
			<label class="fb-field">Service<input class="fb-input fb-input--mono" bind:value={d.kubernetes.service} pattern={'[a-z0-9]([-a-z0-9]*[a-z0-9])?'} placeholder="postgresql" /><span class="fb-field__hint">Blank: use Host.</span></label>
			<label class="fb-field">Credentials Secret<input class="fb-input fb-input--mono" bind:value={d.kubernetes.secret_name} placeholder="postgresql-credentials" /><span class="fb-field__hint">Blank: the password below.</span></label>
			{#if d.kubernetes.secret_name}
				<label class="fb-field">Password key<input class="fb-input fb-input--mono" bind:value={d.kubernetes.password_key} placeholder="password" /></label>
				<label class="fb-field">User key<input class="fb-input fb-input--mono" bind:value={d.kubernetes.user_key} placeholder="username" /><span class="fb-field__hint">Optional. Overrides User.</span></label>
			{/if}
		</div>
	</fieldset>
{/if}

<div class="grid3">
	<label class="fb-field">User<input class="fb-input" bind:value={d.user} autocomplete="off" placeholder={mssql ? 'Blank: Windows authentication' : 'backup'} /></label>
	<label class="fb-field">Password
		<input class="fb-input" type="password" bind:value={d.password} autocomplete="new-password" disabled={d.clear_password} placeholder={d.has_password ? 'Stored. Blank keeps it.' : ''} />
		{#if d.has_password}<label class="fb-check small"><input type="checkbox" bind:checked={d.clear_password} /><span>Clear the stored password</span></label>{/if}
	</label>
	{#if !cluster}
		<label class="fb-field">Credential profile on the agent
			<input class="fb-input" bind:value={d.profile} list="db-profiles" autocomplete="off" placeholder="Default: the engine's name" />
			<datalist id="db-profiles">{#each profiles as p (p.name)}<option value={p.name}></option>{/each}</datalist>
			<span class="fb-field__hint">Keeps the password on the agent, so the server never sees it.</span>
		</label>
	{/if}
</div>
{#if !cluster && !mssql}
	<p class="fb-field__hint">With user, password and profile all blank, an agent running as root on the database host uses local access: PostgreSQL peer, the MySQL socket, or MongoDB without auth.</p>
{/if}

<Check label="Only back up some databases" desc="Leave unticked to back up every database on the server."
	bind:checked={() => filtering ?? d.databases.length + d.exclude_databases.length > 0, (on) => { filtering = on; if (!on) [d.databases, d.exclude_databases] = [[], []]; }}>
	<div class="grid2">
		<Lines bind:value={d.databases} label="Include databases" placeholder={'app\nanalytics'} hint="One per line. Empty means all." />
		<Lines bind:value={d.exclude_databases} label="Exclude databases" placeholder="template0" hint="Skipped even when they match the include list." />
	</div>
</Check>

<details class="advanced">
	<summary>Advanced</summary>
	<div class="grid3">
		<label class="fb-field">TLS
			<select class="fb-select" bind:value={d.tls.mode}>
				<option value="">Default (prefer)</option>
				<option value="disable">Off</option>
				<option value="require">Required, not verified</option>
				<option value="verify-ca">Verify the CA</option>
				<option value="verify-full">Verify the CA and hostname</option>
			</select>
		</label>
		{#if !cluster}<label class="fb-field">CA file on the agent<input class="fb-input fb-input--mono" bind:value={d.tls.ca_file} placeholder="/etc/ssl/certs/corp-ca.pem" /></label>{/if}
		{#if !mssql}
			<label class="fb-field">Dump compression
				<select class="fb-select" bind:value={d.compression}><option value="none">None (best deduplication)</option><option value="gzip">gzip (less spool space)</option></select>
			</label>
		{/if}
		<label class="fb-field">Backup group<input class="fb-input fb-input--mono" bind:value={d.backup_id} pattern={'[A-Za-z0-9_][A-Za-z0-9._-]*'} placeholder="db-{d.engine}-{d.host || 'host'}" /><span class="fb-field__hint">Changing it starts a new snapshot chain.</span></label>
		{#if cluster}<label class="fb-field">Tools image<input class="fb-input fb-input--mono" bind:value={d.kubernetes.tools_image} placeholder="postgres:17" /><span class="fb-field__hint">Blank: matches the server's version.</span></label>{/if}
	</div>

	{#if d.engine === 'postgres'}
		<h3>PostgreSQL</h3>
		<div class="grid3">
			<label class="fb-field">Mode
				<select class="fb-select" bind:value={d.postgres.mode}>
					<option value="dump">Logical dump (pg_dump per database)</option>
					<option value="basebackup">Physical (pg_basebackup and WAL)</option>
					<option value="both">Both</option>
				</select>
			</label>
			<label class="fb-field">Dump format
				<select class="fb-select" bind:value={d.postgres.format}><option value="custom">custom (pg_restore)</option><option value="plain">plain SQL (psql)</option></select>
			</label>
			<label class="fb-field">Role passwords in globals
				<select class="fb-select" bind:value={d.postgres.role_passwords}><option value="auto">auto (when superuser)</option><option value="include">include</option><option value="omit">omit</option></select>
			</label>
		</div>
		<Check bind:checked={d.postgres.globals} label="Include globals" desc="Roles and tablespaces, through pg_dumpall." />
		<Lines bind:value={d.postgres.extra_dump_args} label="Extra pg_dump arguments" placeholder="--exclude-table-data=cron.job" hint="One per line." />
	{:else if d.engine === 'mysql'}
		<h3>MySQL / MariaDB</h3>
		<Check bind:checked={d.mysql.single_transaction} label="Consistent snapshot" desc="--single-transaction, for InnoDB tables." />
		<Check bind:checked={d.mysql.include_binlogs} label="Include binary logs written since the last run" desc="Needs log_bin and REPLICATION SLAVE. Rotates the binlog on every run." />
		<Check bind:checked={d.mysql.per_database} label="One file per database" desc="Restores databases one at a time. The dumps run one after another, so they aren't consistent with each other." />
		<Lines bind:value={d.mysql.extra_dump_args} label="Extra dump arguments" hint="One per line." />
	{:else if d.engine === 'mongodb'}
		<h3>MongoDB</h3>
		<div class="grid2">
			<label class="fb-field">Auth mechanism
				<select class="fb-select" bind:value={d.mongodb.auth_mechanism}>
					<option value="">Default (SCRAM, negotiated)</option>
					{#each ['SCRAM-SHA-256', 'SCRAM-SHA-1', 'MONGODB-X509', 'PLAIN', 'GSSAPI', 'MONGODB-AWS'] as m (m)}<option value={m}>{m}</option>{/each}
				</select>
			</label>
			<label class="fb-field">Read preference
				<select class="fb-select" bind:value={d.mongodb.read_preference}>
					<option value="">Default (primary)</option>
					{#each ['secondaryPreferred', 'secondary', 'nearest'] as m (m)}<option value={m}>{m}</option>{/each}
				</select>
			</label>
			<label class="fb-field">Auth source<input class="fb-input fb-input--mono" bind:value={d.mongodb.auth_source} placeholder="admin" /><span class="fb-field__hint">$external for X.509, LDAP, Kerberos and AWS.</span></label>
			<label class="fb-field">Replica set<input class="fb-input fb-input--mono" bind:value={d.mongodb.replica_set} placeholder="rs0" /></label>
		</div>
		<Check bind:checked={d.mongodb.oplog} label="Capture the oplog" desc="A point-in-time dump on replica sets (all databases). Restore with --oplogReplay." />
		<Lines bind:value={d.mongodb.extra_args} label="Extra mongodump arguments" hint="One per line." />
	{:else if mssql}
		<h3>SQL Server</h3>
		<p class="fb-field__hint">SQL Server writes native backup files into a directory on its own host. The agent uploads them and deletes them. No client tools are needed.</p>
		<div class="grid2">
			<label class="fb-field">Mode
				<select class="fb-select" bind:value={d.mssql.mode}>
					<option value="auto">Auto: full when due or the chain broke, differential otherwise</option>
					<option value="full">Full</option>
					<option value="differential">Differential</option>
					<option value="log">Transaction log only (own job, short schedule)</option>
				</select>
			</label>
			<label class="fb-field">New full every (days)<input class="fb-input" type="number" min="1" max="365" bind:value={d.mssql.full_every_days} /></label>
			<label class="fb-field">Backup directory, as SQL Server sees it<input class="fb-input fb-input--mono" bind:value={d.mssql.backup_dir} placeholder={'D:\\SQLBackup'} /><span class="fb-field__hint">Blank: the instance's default backup path.</span></label>
			<label class="fb-field">The same directory, as the agent sees it<input class="fb-input fb-input--mono" bind:value={d.mssql.agent_dir} placeholder={'\\\\sqlhost\\SQLBackup'} /><span class="fb-field__hint">Only when it differs, for a share or bind mount.</span></label>
		</div>
		<Check bind:checked={d.mssql.include_log} label="Also back up the transaction log" desc="For databases in the FULL or BULK_LOGGED recovery model, after their full or differential backup." />
		<Check bind:checked={d.mssql.compression} label="Native backup compression" desc="Smaller spool, much worse deduplication in PBS. Not on Express." />
		<Check bind:checked={d.mssql.copy_only} label="Copy-only backups" desc="Leaves another tool's backup chain alone. Full or log mode only." />
	{/if}
</details>
