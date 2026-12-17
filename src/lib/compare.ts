/**
 * Comparar resolutores: la misma consulta en todos a la vez, para ver si un cambio
 * reciente ya se ve en todos (propagación).
 */
import type { Resolver } from '../data/resolvers';
import { answersOfType, rcodeName, type QueryResult, type RecordType } from './doh';
import { formatValue } from './records';

export const COMPARE_TYPES: readonly RecordType[] = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'CAA'];

export interface ResolverAnswer {
	resolver: Resolver;
	ok: boolean;
	rcode: string | null;
	/** Valores normalizados y ordenados, para comparar. */
	values: string[];
	/** TTL más bajo de la respuesta: lo que falta para que caduque en ese resolutor. */
	ttl: number | null;
	ad: boolean;
	error: string | null;
	ms: number;
}

export type CompareVerdict = 'match' | 'differ' | 'partial' | 'all-failed';

export interface CompareResult {
	name: string;
	type: RecordType;
	answers: ResolverAnswer[];
	verdict: CompareVerdict;
	message: string;
}

/** Normaliza un valor para comparar: sin punto final, nombres en minúsculas, TXT unido. */
export function normalizeValue(type: RecordType, data: string): string {
	const f = formatValue(type, data);
	const value = f.priority !== null && type === 'MX' ? `${f.priority} ${f.value}` : f.value;
	if (type === 'TXT') return value;
	return value.toLowerCase().replace(/\s+/g, ' ');
}

export function toAnswer(resolver: Resolver, type: RecordType, q: QueryResult): ResolverAnswer {
	if (!q.ok) return { resolver, ok: false, rcode: null, values: [], ttl: null, ad: false, error: q.error.message, ms: q.ms };
	const records = answersOfType(q.response, type);
	return {
		resolver,
		ok: true,
		rcode: rcodeName(q.response.status),
		values: records.map((r) => normalizeValue(type, r.data)).sort(),
		ttl: records.length ? Math.min(...records.map((r) => r.ttl)) : null,
		ad: q.response.ad,
		error: null,
		ms: q.ms,
	};
}

const signature = (a: ResolverAnswer) => `${a.rcode}|${a.values.join('\n')}`;

export function verdictFor(answers: ResolverAnswer[]): { verdict: CompareVerdict; message: string } {
	const good = answers.filter((a) => a.ok);
	if (!good.length) return { verdict: 'all-failed', message: 'Ningún resolutor ha respondido. Revisa tu conexión.' };
	const same = new Set(good.map(signature)).size === 1;
	if (good.length < answers.length) {
		const failed = answers.filter((a) => !a.ok).map((a) => a.resolver.name).join(', ');
		return {
			verdict: 'partial',
			message: same ? `${failed} no ha respondido; el resto coincide.` : `${failed} no ha respondido y el resto no coincide.`,
		};
	}
	return same
		? { verdict: 'match', message: 'Todos los resolutores dan la misma respuesta.' }
		: { verdict: 'differ', message: 'Los resolutores no coinciden: probablemente un cambio reciente todavía no ha llegado a todos.' };
}

/** Lanza la misma consulta en todos los resolutores a la vez. */
export async function compareResolvers(
	entries: { resolver: Resolver; query: (name: string, type: RecordType) => Promise<QueryResult> }[],
	name: string,
	type: RecordType,
): Promise<CompareResult> {
	const answers = await Promise.all(entries.map(async (e) => toAnswer(e.resolver, type, await e.query(name, type))));
	return { name, type, answers, ...verdictFor(answers) };
}
