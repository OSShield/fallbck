import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

// `npm run dev` proxies everything but the UI to a running server
const server = process.env.FALLBCK_URL ?? 'http://127.0.0.1:8080';

export default defineConfig({
	plugins: [
		sveltekit({
			adapter: adapter({ fallback: 'index.html' }),
			paths: { base: '/ui', relative: false }
		})
	],
	server: { proxy: { '^/(?!ui(/|$))': server } }
});
