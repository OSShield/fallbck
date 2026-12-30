<script lang="ts">
	import { session } from '#lib/api.ts';
	import LinkMenu from '#lib/LinkMenu.svelte';
	import { sourceLinks } from '#lib/sources.ts';
</script>

<svelte:head><title>Settings | FallBCK</title></svelte:head>
<div class="head"><div><h1 class="fb-display">Settings</h1><p>Everything but the sources opens in the current UI for now.</p></div></div>
<LinkMenu
	groups={[
		sourceLinks,
		['Backups', [['/targets', 'Datastores', 'Proxmox Backup Servers, API tokens and encryption keys', 'targets:read']]],
		['Access', [
			['/tokens', 'Enrollment tokens', 'Let new agents join this server', 'agents:enroll'],
			['/apikeys', 'API keys', 'For scripts and other systems', 'apikeys:manage'],
			['/access', 'Roles and access', 'Who can see and do what, and their sessions', 'rbac:manage'],
			['/audit', 'Audit log', 'What was changed, when and by whom', 'audit:read']
		]],
		...(session.me.server.temporal_ui ? [['Server', [['/temporal/', 'Temporal UI', 'The workflows behind each run', 'temporal:ui']]] as any] : [])
	]}
/>
