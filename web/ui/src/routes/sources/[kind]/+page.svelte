<script lang="ts">
	import { page } from '$app/state';
	import { can } from '#lib/api.ts';
	import { dateTime } from '#lib/format.ts';
	import LabelBadges from '#lib/LabelBadges.svelte';
	import { clock, Live } from '#lib/live.svelte.ts';
	import Loading from '#lib/Loading.svelte';
	import { backends, kinds, providers, readable } from '#lib/sources.ts';
	import { isApp, remoteEndpoint, type KindName } from '#lib/sources/payload.ts';

	const key = page.params.kind as KindName;
	const kind = kinds[key];
	// Sources have no events of their own; a job event may change the job counts
	const list = new Live<({ id: string; name: string; labels: Record<string, string>; jobs: number } & Record<string, any>)[] | null>(() => kind.api, ['job']);

	const credentials = (x: Record<string, any>): [text: string, look?: string] => {
		if (x.auth_method === 'agent') return ['On the agents'];
		if (key === 'git') return [!x.has_token ? 'None on the server' : isApp(x as any) ? 'GitHub App' : 'Sealed on the server'];
		if (key === 'remotes') return [x.has_secret ? 'Sealed on the server' : 'None'];
		if (!x.has_secret && !x.has_certificate) return ['Missing', 'bad'];
		return [x.auth_method === 'certificate' ? 'Certificate, sealed on the server' : 'Sealed on the server'];
	};
	const expiry = (at?: string): [text: string, look: string] => {
		if (!at) return ['–', 'num'];
		const left = Date.parse(at) - clock.now;
		// The day itself, not the instant: a date typed in is midnight UTC
		return [(left <= 0 ? 'Expired ' : '') + at.slice(0, 10), left <= 0 ? 'bad' : left < 30 * 86400e3 ? 'warn' : ''];
	};
</script>

<svelte:head><title>{kind.title} | FallBCK</title></svelte:head>
<div class="with-menu">
	<nav class="fb-menu" aria-label="Sources">
		<div class="fb-menu__group">Connections</div>
		{#each readable() as k (k)}<a href="/ui/sources/{k}" aria-current={k === key ? 'page' : undefined}>{kinds[k].title}</a>{/each}
	</nav>
	<div class="grow">
		<div class="head">
			<div><h1 class="fb-display">{kind.title}</h1><p>{kind.intro}</p></div>
			{#if can(`${kind.perm}:write`)}<a class="fb-btn fb-btn--primary" href="/ui/sources/{key}/new">Add {kind.item}</a>{/if}
		</div>
		<section class="fb-frame scroll" aria-label={kind.title}>
			<Loading of={list}>
				{#snippet children(all)}
					{#if all?.length}
						<table>
							<thead><tr>
								<th>Name</th>
								{#if key === 'tenants'}<th class="wide-cell">Tenant ID</th>{:else}<th>{key === 'git' ? 'Provider' : 'Backend'}</th><th class="wide-cell">{key === 'git' ? 'URL' : 'Endpoint'}</th>{/if}
								<th class="wide-cell">Credentials</th>
								{#if key !== 'remotes'}<th>Expires</th>{/if}
								<th class="right">Jobs</th>
							</tr></thead>
							<tbody>
								{#each all as x (x.id)}
									{@const [cred, credLook] = credentials(x)}
									{@const at = x.secret_expires ?? x.token_expires}
									{@const [exp, expLook] = expiry(at)}
									<tr>
										<td><a class="fb-row__title" href="/ui/sources/{key}/{x.id}">{x.name}</a><div class="badges"><LabelBadges labels={x.labels} /></div></td>
										{#if key === 'tenants'}<td class="wide-cell"><code>{x.tenant_id}</code></td>
										{:else}<td>{key === 'git' ? providers[x.provider] : backends[x.backend]}</td><td class="wide-cell"><code>{key === 'git' ? x.base_url : remoteEndpoint(x)}</code></td>{/if}
										<td class="wide-cell {credLook}">{cred}</td>
										{#if key !== 'remotes'}<td class={expLook} title={at ? dateTime(at) : undefined}>{exp}</td>{/if}
										<td class="right">{x.jobs}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					{:else}
						<div class="pad"><div class="fb-empty"><strong>No {kind.item}s yet</strong><span class="fb-muted">{kind.empty}</span>
							{#if can(`${kind.perm}:write`)}<a class="fb-btn fb-btn--primary" href="/ui/sources/{key}/new">Add {kind.item}</a>{/if}</div></div>
					{/if}
				{/snippet}
			</Loading>
		</section>
	</div>
</div>
