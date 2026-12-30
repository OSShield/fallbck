import { can } from './api.ts';
import type { Group } from './settings.ts';
import type { KindName } from './sources/payload.ts';

/** What jobs back up besides the agent's own host; key is the page below /ui/sources */
export const kinds: Record<KindName, { api: string; perm: string; title: string; item: string; about: string; intro: string; empty: string }> = {
	tenants: {
		api: '/m365/tenants',
		perm: 'tenants',
		title: 'Microsoft 365 tenants',
		item: 'tenant',
		about: 'App registrations that jobs back up mail, OneDrive, SharePoint and Teams with',
		intro: 'Tenants that Microsoft 365 backup jobs can use. Credentials can stay on the agent so they never reach the server.',
		empty: 'A tenant is an Entra app registration that FallBCK reads Microsoft 365 with.'
	},
	git: {
		api: '/vcs/connections',
		perm: 'connections',
		title: 'Git connections',
		item: 'connection',
		about: 'GitLab, GitHub and plain git servers',
		intro: 'GitLab, GitHub and other git servers that Git jobs read from. A job takes its repositories from one connection.',
		empty: "A connection is a git server and, if you don't want to keep it on the agent, the token to read it with."
	},
	remotes: {
		api: '/remotes',
		perm: 'remotes',
		title: 'Remote storage',
		item: 'remote',
		about: 'S3, Azure, SFTP, SMB, FTP and WebDAV',
		intro: 'Storage that remote jobs back up through an agent. FallBCK only reads from it.',
		empty: "A remote is a storage endpoint and, if you don't want to keep it on the agent, the credential to read it with."
	}
};

export const readable = () => (Object.keys(kinds) as KindName[]).filter((k) => can(`${kinds[k].perm}:read`));

export const sourceLinks: Group = [
	'Connections',
	Object.entries(kinds).map(([k, v]) => [`/ui/sources/${k}`, v.title, v.about, `${v.perm}:read`])
];

export const backends: Record<string, string> = {
	s3: 'S3', azureblob: 'Azure Blob', azurefiles: 'Azure Files', sftp: 'SFTP', smb: 'SMB', ftp: 'FTP', webdav: 'WebDAV'
};
export const providers: Record<string, string> = { gitlab: 'GitLab', github: 'GitHub', git: 'Plain git' };
