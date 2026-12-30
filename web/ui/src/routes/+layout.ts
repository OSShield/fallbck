import { api, session, type Me } from '#lib/api.ts';
import { zone } from '#lib/format.ts';

export const ssr = false;

export async function load() {
	session.me ??= await api<Me>('/auth/me');
	zone.timeZone = session.me.server.timezone || 'UTC';
}
