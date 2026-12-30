import { can, session } from './api.ts';

export type Group = [group: string, links: [href: string, label: string, about: string, perm: string][]];

/** The links this user may open; groups without any are gone */
export const visible = (groups: Group[]) =>
	groups.map(([g, links]): Group => [g, links.filter((l) => !l[3] || can(l[3]))]).filter(([, links]) => links.length);

/** A function: what's there depends on the server, which is only known once signed in */
export const settings = (): Group[] => [
	['Storage', [
		['/ui/settings/datastores', 'Datastores', 'Where jobs write to on Proxmox Backup Server', 'targets:read'],
		['/ui/settings/keyrings', 'Key rings', 'Encryption keys, and the files to restore with', 'keyrings:read']
	]],
	['Agents', [['/ui/settings/tokens', 'Enrollment tokens', 'Let new agents join this server', 'agents:enroll']]],
	['Security', [
		['/ui/settings/access', 'Users and roles', 'Who can see and do what, and their sessions', 'rbac:manage'],
		['/ui/settings/apikeys', 'API keys', 'For scripts and other systems', 'apikeys:manage'],
		['/ui/settings/audit', 'Audit log', 'What was changed, when and by whom', 'audit:read']
	]],
	...(session.me.server.temporal_ui ? [['Server', [['/temporal/', 'Temporal UI ↗', 'The workflows behind each run', 'temporal:ui']]] as Group] : [])
];

/** Where the Settings tab goes; the menu page itself when there's nothing else */
export const firstSetting = () => {
	const href = visible(settings())[0]?.[1][0][0] ?? '';
	return href.startsWith('/ui/') ? href : '/ui/settings';
};
