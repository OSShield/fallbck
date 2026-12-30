<script lang="ts">
	import { api } from '#lib/api.ts';
	import Badge from '#lib/Badge.svelte';
	import { ago, dateTime } from '#lib/format.ts';
	import { act, clock, Live, notify } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import MenuPage from '#lib/MenuPage.svelte';
	import { settings } from '#lib/settings.ts';

	interface Binding { id: string; kind: string; subject: string; role: string; selector: string; created_by: string; created_at: string; last_seen?: string; stale: boolean }
	interface Session { id: string; subject: string; email: string; name: string; source_ip: string; user_agent: string; created_at: string; last_seen_at: string; expires_at: string; current: boolean }
	const bindings = new Live<Binding[] | null>(() => '/rbac/bindings', []);
	const roles = new Live<{ name: string; builtin: boolean; description: string; permissions: string[]; bindings: number }[]>(() => '/rbac/roles', []);
	const sessions = new Live<Session[]>(() => '/rbac/sessions', []);
	const roleLink = (name: string) => `/ui/settings/access/role?name=${encodeURIComponent(name)}`;

	const unbind = (b: Binding) =>
		confirm(`Remove ${b.role} from ${b.subject}? They lose this access within 30 seconds.`) &&
		act(async () => {
			await api(`/rbac/bindings/${b.id}`, { method: 'DELETE' });
			notify('Access removed');
			bindings.reload();
			roles.reload();
		});
	const signOut = (x: Session) =>
		confirm(x.current ? "This is the session you're using, so you'll be signed out. Continue?" : `End this session of ${x.email || x.name || x.subject}? It stops working within 30 seconds.`) &&
		act(async () => {
			await api(`/rbac/sessions/${x.id}`, { method: 'DELETE' });
			if (x.current) return void (location.href = '/login');
			notify('Session ended');
			sessions.reload();
		});
	const signOutAll = (email: string) =>
		confirm(`Sign ${email} out everywhere?${sessions.data?.some((x) => x.current && x.email === email) ? " That's you." : ''}`) &&
		act(async () => {
			const n = (await api<{ sessions: number }>(`/rbac/sessions?email=${encodeURIComponent(email)}`, { method: 'DELETE' })).sessions;
			notify(`${n} session${n === 1 ? '' : 's'} ended`);
			sessions.reload();
		});
</script>

<MenuPage menu="Settings" groups={settings()} title="Users and roles" intro="A role is a set of permissions. Give it to a user, a group or a claim from your identity provider, on everything or only on objects with certain labels. Changes apply within 30 seconds.">
	{#snippet action()}<a class="fb-btn fb-btn--primary" href="/ui/settings/access/new">Give access</a>{/snippet}
	<section class="fb-frame scroll">
		<div class="fb-frame__head"><h2 class="fb-frame__title">Who has access</h2></div>
		<Loading of={bindings}>
			{#snippet children(all)}
				{#if all?.length}
					<table>
						<thead><tr><th>Who</th><th>Role</th><th class="wide-cell">On</th><th class="wide-cell">Last sign-in</th><th></th></tr></thead>
						<tbody>
							{#each all as b (b.id)}
								<tr>
									<td><strong>{b.subject}</strong><br /><small title="Added by {b.created_by}, {dateTime(b.created_at)}">{{ user: 'User', group: 'Group', claim: 'Claim' }[b.kind] ?? b.kind}</small></td>
									<td><a class="fb-link" href={roleLink(b.role)}>{b.role}</a></td>
									<td class="wide-cell">{#if b.selector}<code>{b.selector}</code>{:else}Everything{/if}</td>
									<td class="wide-cell" title={dateTime(b.last_seen)}>{ago(b.last_seen, clock.now)}{#if b.stale}<br /><small class="warn">Not seen for 90 days</small>{/if}</td>
									<td class="right"><button type="button" class="fb-btn" aria-label="Remove {b.role} from {b.subject}" onclick={() => unbind(b)}>Remove</button></td>
								</tr>
							{/each}
						</tbody>
					</table>
				{:else}<p class="pad fb-muted">Nobody has been given access yet.</p>{/if}
			{/snippet}
		</Loading>
	</section>

	<section class="fb-frame scroll">
		<div class="fb-frame__head"><h2 class="fb-frame__title">Roles</h2><a class="fb-link" href="/ui/settings/access/role">New role</a></div>
		<Loading of={roles}>
			{#snippet children(all)}
				<table>
					<thead><tr><th>Name</th><th class="wide-cell">Permissions</th><th class="right">Used by</th></tr></thead>
					<tbody>
						{#each all as r (r.name)}
							<tr>
								<td><a class="fb-row__title" href={roleLink(r.name)}>{r.name}</a> {#if r.builtin}<Badge look="outline" text="Built in" />{/if}<br /><small>{r.description}</small></td>
								<td class="wide-cell">{r.permissions.length}</td>
								<td class="right">{r.bindings}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			{/snippet}
		</Loading>
	</section>

	<section class="fb-frame scroll">
		<div class="fb-frame__head"><h2 class="fb-frame__title">Sessions</h2></div>
		<Loading of={sessions}>
			{#snippet children(all)}
				{#if all.length}
					<table>
						<thead><tr><th>User</th><th class="wide-cell">Last active</th><th class="wide-cell">Signed in</th><th class="wide-cell">From</th><th></th></tr></thead>
						<tbody>
							{#each all as x (x.id)}
								<tr>
									<td><strong>{x.email || x.name || x.subject}</strong>{#if x.current}<br /><small>This session</small>{/if}</td>
									<td class="wide-cell">{ago(x.last_seen_at, clock.now)}</td>
									<td class="wide-cell" title="Expires {dateTime(x.expires_at)}">{dateTime(x.created_at)}</td>
									<td class="wide-cell" title={x.user_agent}>{x.source_ip}</td>
									<td><div class="actions end"><button type="button" class="fb-btn" onclick={() => signOut(x)}>End session</button>{#if x.email}<button type="button" class="fb-btn" onclick={() => signOutAll(x.email)}>Sign out everywhere</button>{/if}</div></td>
								</tr>
							{/each}
						</tbody>
					</table>
				{:else}<p class="pad fb-muted">Nobody is signed in through a browser. API keys don't show here.</p>{/if}
			{/snippet}
		</Loading>
		<div class="fb-list__foot"><span>Someone changed groups at the identity provider? Sign them out everywhere, and the next sign-in picks it up.</span></div>
	</section>
</MenuPage>
