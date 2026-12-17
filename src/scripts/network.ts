/**
 * Único punto del código que sale a la red.
 * Solo deja pasar peticiones a los resolutores de data/resolvers.ts (la CSP lo refuerza con connect-src).
 */
import { RESOLVERS } from '../data/resolvers';
import type { FetchFn } from '../lib/doh';

const allowed = RESOLVERS.map((r) => r.url);

export const browserFetch: FetchFn = (url, init) => {
	if (!allowed.some((base) => url.startsWith(`${base}?`))) {
		return Promise.reject(new TypeError('Destino no permitido'));
	}
	return window.fetch(url, init);
};
