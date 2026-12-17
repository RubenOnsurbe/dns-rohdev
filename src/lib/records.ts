/**
 * Pestaña Registros: consulta los tipos elegidos en paralelo y prepara las filas de las tablas.
 * Sin interfaz: recibe una función de consulta (la de la sesión) y devuelve datos.
 */
import { answersOfType, explainStatus, rcodeName, parseTxtData, type DnsResponse, type QueryError, type QueryResult, type RecordType } from './doh';

export const DEFAULT_TYPES: readonly RecordType[] = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'CAA'];
export const EXTRA_TYPES: readonly RecordType[] = ['SRV', 'PTR', 'HTTPS', 'SVCB', 'DS', 'DNSKEY'];
export const ALL_TYPES: readonly RecordType[] = [...DEFAULT_TYPES, ...EXTRA_TYPES];

export type QueryFn = (name: string, type: RecordType) => Promise<QueryResult>;

/** TTL legible: 300 → «5 min», 3600 → «1 h», 90000 → «1 d 1 h». */
export function formatTtl(seconds: number): string {
	if (!Number.isFinite(seconds) || seconds < 0) return '—';
	if (seconds < 60) return `${seconds} s`;
	const d = Math.floor(seconds / 86400);
	const h = Math.floor((seconds % 86400) / 3600);
	const m = Math.floor((seconds % 3600) / 60);
	const s = seconds % 60;
	const parts: string[] = [];
	if (d) parts.push(`${d} d`);
	if (h) parts.push(`${h} h`);
	if (m && !d) parts.push(`${m} min`);
	if (s && !d && !h) parts.push(`${s} s`);
	return parts.slice(0, 2).join(' ');
}

/** Quita el punto final de un nombre («mail.example.com.» → «mail.example.com»). */
export const stripDot = (name: string) => (name.length > 1 ? name.replace(/\.$/, '') : name);

export interface RecordRow {
	name: string;
	ttl: number;
	ttlHuman: string;
	/** Valor listo para mostrar (TXT unido, nombres sin punto final). */
	value: string;
	/** Prioridad en MX y SRV. */
	priority: number | null;
	/** Explicación corta de lo que significa, si la hay. */
	note: string | null;
}

export type TypeStatus = 'ok' | 'empty' | 'nxdomain' | 'servfail' | 'dns-error' | 'error';

export interface TypeResult {
	type: RecordType;
	status: TypeStatus;
	/** Código DNS (NOERROR, NXDOMAIN…) o null si falló la red. */
	rcode: string | null;
	/** Frase en lenguaje claro. */
	message: string;
	rows: RecordRow[];
	ad: boolean;
	comment: string | null;
	error: QueryError | null;
	ms: number;
}

export interface CnameLink {
	from: string;
	to: string;
	ttl: number;
}

export type DnssecState = 'validated' | 'not-validated' | 'unknown';

export interface RecordsReport {
	name: string;
	results: TypeResult[];
	/** Cadena CNAME completa desde el nombre consultado hasta el destino final. */
	cnameChain: CnameLink[];
	dnssec: DnssecState;
	nxdomain: boolean;
}

/** Valor legible de un registro según su tipo. */
export function formatValue(type: string, data: string): { value: string; priority: number | null; note: string | null } {
	const d = data.trim();
	switch (type) {
		case 'TXT':
			return { value: parseTxtData(d), priority: null, note: null };
		case 'CNAME':
		case 'NS':
		case 'PTR':
			return { value: stripDot(d), priority: null, note: null };
		case 'MX': {
			const m = /^(\d+)\s+(\S+)$/.exec(d);
			if (!m) return { value: d, priority: null, note: null };
			const host = stripDot(m[2]);
			const isNull = m[2] === '.';
			return {
				value: isNull ? '.' : host,
				priority: Number(m[1]),
				note: isNull ? 'MX nulo: el dominio declara que no recibe correo (RFC 7505).' : null,
			};
		}
		case 'SRV': {
			const m = /^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)$/.exec(d);
			if (!m) return { value: d, priority: null, note: null };
			return { value: `${stripDot(m[4])}:${m[3]}`, priority: Number(m[1]), note: `Peso ${m[2]}` };
		}
		case 'SOA': {
			const p = d.split(/\s+/);
			if (p.length !== 7) return { value: d, priority: null, note: null };
			return {
				value: d,
				priority: null,
				note: `Primario ${stripDot(p[0])} · contacto ${stripDot(p[1])} · serie ${p[2]} · TTL negativo ${formatTtl(Number(p[6]))}`,
			};
		}
		case 'CAA': {
			const m = /^(\d+)\s+(\S+)\s+"?(.*?)"?$/.exec(d);
			if (!m) return { value: d, priority: null, note: null };
			const tag = m[2].toLowerCase();
			const notes: Record<string, string> = {
				issue: `Autoriza a ${m[3] || 'ninguna autoridad'} a emitir certificados.`,
				issuewild: `Autoriza a ${m[3] || 'ninguna autoridad'} a emitir certificados comodín (*).`,
				iodef: 'Dónde avisar de solicitudes que no cumplen la política.',
			};
			return { value: d, priority: null, note: notes[tag] ?? null };
		}
		case 'DS':
		case 'DNSKEY':
			return { value: d.replace(/\s+/g, ' '), priority: null, note: type === 'DNSKEY' && /^257\s/.test(d) ? 'Clave de firma de claves (KSK).' : null };
		default:
			return { value: d, priority: null, note: null };
	}
}

function toResult(type: RecordType, q: QueryResult): TypeResult {
	if (!q.ok) {
		return { type, status: 'error', rcode: null, message: q.error.message, rows: [], ad: false, comment: null, error: q.error, ms: q.ms };
	}
	const r: DnsResponse = q.response;
	const rows = answersOfType(r, type).map<RecordRow>((a) => {
		const f = formatValue(type, a.data);
		return { name: a.name, ttl: a.ttl, ttlHuman: formatTtl(a.ttl), ...f };
	});
	if (type === 'MX' || type === 'SRV') rows.sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0) || a.value.localeCompare(b.value));
	let status: TypeStatus;
	if (r.status === 0) status = rows.length ? 'ok' : 'empty';
	else if (r.status === 3) status = 'nxdomain';
	else if (r.status === 2) status = 'servfail';
	else status = 'dns-error';
	return {
		type,
		status,
		rcode: rcodeName(r.status),
		message: explainStatus(r.status, rows.length > 0),
		rows,
		ad: r.ad,
		comment: r.comment,
		error: null,
		ms: q.ms,
	};
}

/** Sigue los CNAME de una respuesta desde `name` hasta el final (con protección contra bucles). */
export function cnameChain(name: string, responses: DnsResponse[]): CnameLink[] {
	const map = new Map<string, { to: string; ttl: number }>();
	for (const r of responses) {
		for (const a of r.answers) if (a.type === 'CNAME' && !map.has(a.name)) map.set(a.name, { to: stripDot(a.data).toLowerCase(), ttl: a.ttl });
	}
	const chain: CnameLink[] = [];
	const seen = new Set<string>();
	let current = name.toLowerCase();
	while (map.has(current) && !seen.has(current) && chain.length < 16) {
		seen.add(current);
		const next = map.get(current)!;
		chain.push({ from: current, to: next.to, ttl: next.ttl });
		current = next.to;
	}
	return chain;
}

/** Consulta los tipos pedidos en paralelo. */
export async function lookupRecords(query: QueryFn, name: string, types: readonly RecordType[]): Promise<RecordsReport> {
	const results = await Promise.all(types.map(async (type) => ({ type, q: await query(name, type) })));
	const typed = results.map(({ type, q }) => toResult(type, q));
	const responses = results.flatMap(({ q }) => (q.ok ? [q.response] : []));
	const answered = responses.filter((r) => r.status === 0 || r.status === 3);
	let dnssec: DnssecState = 'unknown';
	if (answered.length) dnssec = answered.every((r) => r.ad) ? 'validated' : 'not-validated';
	return {
		name,
		results: typed,
		cnameChain: cnameChain(name, responses),
		dnssec,
		nxdomain: typed.length > 0 && typed.every((t) => t.status === 'nxdomain' || t.status === 'error') && typed.some((t) => t.status === 'nxdomain'),
	};
}

// ---------- TXT para las comprobaciones de correo ----------

export interface TxtLookup {
	name: string;
	status: TypeStatus;
	/** TXT ya unidos (sin comillas ni cadenas partidas). */
	texts: string[];
	/** Destino del CNAME, si el nombre es un alias (DKIM de Microsoft 365). */
	cname: string | null;
	message: string;
	ttl: number | null;
}

/** Consulta los TXT de un nombre y los devuelve unidos. */
export async function lookupTxt(query: QueryFn, name: string): Promise<TxtLookup> {
	const q = await query(name, 'TXT');
	const r = toResult('TXT', q);
	let cname: string | null = null;
	if (q.ok) cname = cnameChain(name, [q.response]).at(-1)?.to ?? null;
	return {
		name,
		status: r.status,
		texts: r.rows.map((row) => row.value),
		cname,
		message: r.message,
		ttl: r.rows[0]?.ttl ?? null,
	};
}

/** ¿El fallo es de red o del resolutor (y no una respuesta DNS)? */
export const isLookupError = (status: TypeStatus) => status === 'error' || status === 'servfail' || status === 'dns-error';
