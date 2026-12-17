/**
 * Respuestas DoH simuladas (formato JSON de Cloudflare y Google) y un `fetch` falso.
 * Solo dominios de documentación: example.com, example.org y example.net.
 * Los tests nunca hacen consultas reales.
 */
import { RECORD_TYPES, type FetchFn, type RecordType } from '../doh';
import type { Resolver } from '../../data/resolvers';

export const testResolver: Resolver = {
	id: 'cloudflare',
	name: 'Cloudflare',
	url: 'https://doh.example.net/dns-query',
	format: 'json',
	headers: { Accept: 'application/dns-json' },
	privacyUrl: 'https://example.net/privacidad',
	docsUrl: 'https://example.net/docs',
	privacySummary: '',
	reviewed: '2026-12-17',
};

export const otherTestResolver: Resolver = { ...testResolver, id: 'google', name: 'Google', url: 'https://doh.example.org/resolve' };

type Rec = [name: string, type: RecordType, data: string, ttl?: number];

export interface FakeAnswer {
	Status?: number;
	AD?: boolean;
	Answer?: Rec[];
	Comment?: string | string[];
}

/** Respuesta JSON como la de los resolutores. */
export function dohJson(name: string, type: RecordType, answer: FakeAnswer = {}): Record<string, unknown> {
	return {
		Status: answer.Status ?? 0,
		TC: false,
		RD: true,
		RA: true,
		AD: answer.AD ?? false,
		CD: false,
		Question: [{ name, type: RECORD_TYPES[type] }],
		...(answer.Answer
			? { Answer: answer.Answer.map(([n, t, data, ttl = 300]) => ({ name: `${n}.`, type: RECORD_TYPES[t], TTL: ttl, data })) }
			: {}),
		...(answer.Comment ? { Comment: answer.Comment } : {}),
	};
}

export type Behaviour = FakeAnswer | 'timeout' | 'network' | { http: number } | 'garbage';

/**
 * Tabla de respuestas: «nombre|TIPO» → respuesta. Lo que no esté en la tabla
 * responde NXDOMAIN. Se puede dar una lista para respuestas distintas en cada intento.
 */
export type ZoneTable = Record<string, Behaviour | Behaviour[]>;

export interface FakeFetch extends FetchFn {
	calls: { url: string; init: RequestInit }[];
}

export function fakeFetch(table: ZoneTable): FakeFetch {
	const attempts = new Map<string, number>();
	const calls: { url: string; init: RequestInit }[] = [];
	const fn = (async (url: string, init: RequestInit) => {
		calls.push({ url, init });
		const u = new URL(url);
		const name = (u.searchParams.get('name') ?? '').toLowerCase();
		const type = (u.searchParams.get('type') ?? 'A') as RecordType;
		const key = `${name}|${type}`;
		const n = attempts.get(key) ?? 0;
		attempts.set(key, n + 1);
		const entry = table[key];
		const behaviour: Behaviour = Array.isArray(entry) ? entry[Math.min(n, entry.length - 1)] : (entry ?? { Status: 3 });
		if (behaviour === 'timeout') {
			return new Promise<Response>((_, reject) => {
				init.signal?.addEventListener('abort', () => reject(new DOMException('Abortada', 'AbortError')));
			});
		}
		if (behaviour === 'network') throw new TypeError('Failed to fetch');
		if (behaviour === 'garbage') return new Response('<html>no</html>', { status: 200 });
		if ('http' in behaviour) return new Response('error', { status: behaviour.http });
		return new Response(JSON.stringify(dohJson(name, type, behaviour)), {
			status: 200,
			headers: { 'Content-Type': 'application/dns-json' },
		});
	}) as FakeFetch;
	fn.calls = calls;
	return fn;
}

export const noSleep = () => Promise.resolve();
