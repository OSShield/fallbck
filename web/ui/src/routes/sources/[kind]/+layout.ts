import { error } from '@sveltejs/kit';
import { kinds } from '#lib/sources.ts';

export function load({ params }) {
	if (!Object.hasOwn(kinds, params.kind)) error(404, 'There is no such page');
}
