<script lang="ts">
	import '../design/tokens.css';
	import '../design/components/bundle.css';
	import '../app.css';
	import { afterNavigate, goto } from '$app/navigation';
	import { page } from '$app/state';
	import { can, session, type Agent, type Job, type Target } from '#lib/api.ts';
	import Icon, { type IconName } from '#lib/Icon.svelte';
	import { act, clock, Live, lists, startLive, toast } from '#lib/live.svelte.ts';
	import { ago } from '#lib/format.ts';
	import { firstSetting } from '#lib/settings.ts';
	import { readable } from '#lib/sources.ts';

	let { children } = $props();
	const { me } = session;

	startLive();
	lists.agents = new Live<Agent[]>(() => (can('agents:read') ? '/agents' : null), ['agent']);
	lists.jobs = new Live<Job[]>(() => (can('jobs:read') ? '/jobs' : null), ['job', 'run']);
	lists.targets = new Live<Target[]>(() => (can('targets:read') ? '/targets' : null), ['target']);

	const tabs = $derived(
		(
			[
				['', 'Overview', 'overview', true],
				['agents', 'Agents', 'agents', can('agents:read'), lists.agents.data?.length],
				['sources', 'Sources', 'sources', can('tenants:read', 'connections:read', 'remotes:read')],
				['jobs', 'Jobs', 'jobs', can('jobs:read'), lists.jobs.data?.length],
				['runs', 'Runs', 'runs', can('jobs:read')],
				['settings', 'Settings', 'settings', true]
			] as [string, string, IconName, boolean, number?][]
		).filter((t) => t[3])
	);
	const path = $derived(page.url.pathname.replace(/^\/ui\/?/, '').split('/'));
	const tab = $derived(tabs.find((t) => t[0] === path[0]));
	const user = me.name || me.email || me.subject;
	const initials = user.split(/[\s.@_-]+/).slice(0, 2).map((w) => w[0]?.toUpperCase()).join('');

	// Where to add things
	const add = [
		...(can('jobs:write') ? [['/ui/jobs/new', 'New backup job']] : []),
		...(can('agents:enroll') ? [['/ui/agents/new', 'Add agent']] : []),
		...(can('targets:write') ? [['/ui/settings/datastores/new', 'Add datastore']] : [])
	];

	let search = $state('');
	let field = $state<HTMLInputElement>();
	const found = $derived.by(() => {
		const q = search.trim().toLowerCase();
		if (!q) return [];
		const match = (s: string) => s.toLowerCase().includes(q);
		return [
			...(lists.jobs.data ?? []).filter((j) => match(j.name)).map((j) => ({ kind: 'Job', icon: 'jobs' as IconName, text: j.name, href: `/ui/jobs/${j.id}` })),
			...(lists.agents.data ?? []).filter((a) => match(a.hostname)).map((a) => ({ kind: 'Agent', icon: 'agent' as IconName, text: a.hostname, href: `/ui/agents/${a.id}` })),
			...(/^#?\d+$/.test(q) && can('jobs:read') ? [{ kind: 'Run', icon: 'runs' as IconName, text: '#' + q.replace('#', ''), href: `/ui/runs?q=${q.replace('#', '')}` }] : [])
		].slice(0, 8);
	});

	function keys(e: KeyboardEvent) {
		if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
			e.preventDefault();
			field?.focus();
		} else if (e.key === 'Escape') {
			search = '';
			closeMenus();
		}
	}
	// <details> menus stay open until told otherwise
	const closeMenus = (except?: Element | null) =>
		document.querySelectorAll<HTMLDetailsElement>('details.menu[open]').forEach((m) => m !== except && (m.open = false));
	function click(e: MouseEvent) {
		const at = e.target as Element;
		closeMenus(at.closest('details.menu > div') ? null : at.closest('details.menu'));
		if (!at.closest('.search')) search = '';
	}
	afterNavigate(() => {
		search = '';
		closeMenus();
	});

	function theme() {
		const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
		document.documentElement.dataset.theme = t;
		localStorage.setItem('fallbck_theme', t);
	}
	const signOut = () =>
		act(async () => {
			const resp = await fetch('/auth/logout', { method: 'POST', headers: { 'X-Requested-With': 'fallbck' } });
			if (!resp.ok && resp.status !== 401) throw new Error("Couldn't sign out, try again");
			location.href = '/login';
		});
</script>

<svelte:window onkeydown={keys} onclick={click} />

<!-- With the counter it's the wide header, where these two open their first page; on phones they're menus -->
{#snippet tabLink([key, label, icon, , count]: (typeof tabs)[number], counter: boolean)}
	<a class="fb-tab" href={counter && key === 'sources' ? `/ui/sources/${readable()[0]}` : counter && key === 'settings' ? firstSetting() : `/ui/${key}`} aria-current={path[0] === key ? 'page' : undefined}>
		<Icon name={icon} />{label}{#if counter && count !== undefined}<span class="fb-counter">{count}</span>{/if}
	</a>
{/snippet}

<a class="skip fb-btn" href="#main">Skip to content</a>
<header class="top">
	<div class="bar">
		<a class="brand" href="/ui/" aria-label="FallBCK, overview">
			<img class="on-light" src="/ui/fallbck-horizontal.svg" alt="" /><img class="on-dark" src="/ui/fallbck-horizontal-dark.svg" alt="" />
			<span class="fb-display">Backup server</span>
		</a>
		<div class="phone-title">
			{#if path[1]}<a href="/ui/{path[0]}" aria-label="Back to {tab?.[1]}"><Icon name="left" size={20} /></a>
			{:else}<img class="on-light" src="/ui/fallbck-icon.svg" alt="" /><img class="on-dark" src="/ui/fallbck-icon-dark.svg" alt="" />{/if}
			<span class="fb-display">{tab?.[1] ?? 'FallBCK'}</span>
		</div>
		<form class="search" role="search" onsubmit={(e) => { e.preventDefault(); if (found[0]) goto(found[0].href); }}>
			<Icon name="search" />
			<input bind:this={field} bind:value={search} type="search" aria-label="Search jobs, agents and runs" placeholder="Search jobs, agents, runs…" autocomplete="off" />
			<kbd>{navigator.platform.startsWith('Mac') ? '⌘' : 'Ctrl '}K</kbd>
			{#if search.trim()}
				<div class="results">
					{#each found as f (f.href)}<a href={f.href}><Icon name={f.icon} />{f.text}<span class="fb-muted">{f.kind}</span></a>
					{:else}<span class="fb-muted">Nothing called “{search.trim()}”</span>{/each}
				</div>
			{/if}
		</form>
		{#if add.length}
			<details class="menu">
				<summary class="fb-btn" aria-label="Create new"><Icon name="plus" /><Icon name="down" size={12} /></summary>
				<div>{#each add as [href, label] (label)}<a {href}>{label}</a>{/each}</div>
			</details>
		{/if}
		<details class="menu">
			<summary class="fb-btn account" aria-label="{user}, account menu">{initials}</summary>
			<div>
				<span class="fb-muted">{user}</span>
				<button type="button" onclick={theme}>Switch light and dark</button>
				<a href="/dashboard">Back to the current UI</a>
				<button type="button" onclick={signOut}>Sign out</button>
				<small class="fb-muted">FallBCK {me.server.version}</small>
			</div>
		</details>
	</div>
	<nav class="fb-tabs" aria-label="Main">{#each tabs as t (t[0])}{@render tabLink(t, true)}{/each}</nav>
</header>

{#if clock.downSince && clock.now - clock.downSince > 5000}
	<p class="offline" role="status">Live updates stopped {ago(new Date(clock.downSince).toISOString(), clock.now)}. Trying to reconnect…</p>
{/if}

<main id="main" class="page" tabindex="-1">{@render children()}</main>

<nav class="bottom" aria-label="Main">
	{#each tabs.filter((t) => t[0] !== 'sources') as t (t[0])}{@render tabLink(t[0] === 'settings' ? [t[0], 'More', 'menu', true] : t, false)}{/each}
</nav>

<div class="toasts" role={toast.error ? 'alert' : 'status'}>
	{#if toast.text}
		<div class="fb-toast">
			<span class={toast.error ? 'bad' : 'good'}><Icon name={toast.error ? 'fail' : 'ok'} size={18} /></span>
			<span class="grow">{toast.text}</span>
			{#if toast.href}<a href={toast.href}>{toast.link}</a>{/if}
			<button type="button" aria-label="Dismiss" onclick={() => (toast.text = '')}><Icon name="close" size={14} /></button>
		</div>
	{/if}
</div>
