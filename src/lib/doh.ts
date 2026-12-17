/**
 * Consultas DNS sobre HTTPS (API JSON) directamente desde el navegador.
 *
 * - Solo se envía el nombre y el tipo de registro, y solo al resolutor elegido.
 * - `fetch` llega como parámetro: así se prueba sin red.
 * - Peticiones sin credenciales, sin Referer y sin caché del navegador.
 * - Tiempo máximo por consulta con AbortController y un reintento con espera progresiva.
 * - Una sesión (un análisis) reutiliza las consultas repetidas y tiene un límite de consultas.
 */
import type { Resolver } from '../data/resolvers';

export const RECORD_TYPES = {
	A: 1,
	NS: 2,
	CNAME: 5,
	SOA: 6,
	PTR: 12,
	MX: 15,
	TXT: 16,
	AAAA: 28,
	SRV: 33,
	DS: 43,
	DNSKEY: 48,
	SVCB: 64,
	HTTPS: 65,
	CAA: 257,
} as const;

export type RecordType = keyof typeof RECORD_TYPES;

const TYPE_BY_CODE = new Map<number, string>(Object.entries(RECORD_TYPES).map(([name, code]) => [code, name]));

/** Nombre del tipo a partir de su número (los desconocidos como TYPE123, RFC 3597). */
export const typeName = (code: number) => TYPE_BY_CODE.get(code) ?? `TYPE${code}`;

export interface DnsRecord {
	/** Nombre sin punto final. */
	name: string;
	type: string;
	ttl: number;
	/** Valor tal como lo da el resolutor (sin normalizar). */
	data: string;
}

export interface DnsResponse {
	/** RCODE: 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN… */
	status: number;
	/** Bit AD: el resolutor ha validado la respuesta con DNSSEC. */
	ad: boolean;
	truncated: boolean;
	answers: DnsRecord[];
	authority: DnsRecord[];
	/** Comentario del resolutor (por ejemplo, el motivo de un SERVFAIL). */
	comment: string | null;
}

export type QueryErrorKind = 'timeout' | 'network' | 'http' | 'invalid' | 'limit' | 'aborted';

export interface QueryError {
	kind: QueryErrorKind;
	/** Código HTTP, si lo hay. */
	httpStatus?: number;
	message: string;
}

export type QueryResult =
	| { ok: true; response: DnsResponse; ms: number; attempts: number; cached: boolean }
	| { ok: false; error: QueryError; ms: number; attempts: number; cached: boolean };

export type FetchFn = (input: string, init: RequestInit) => Promise<Response>;

// ---------- Códigos de respuesta ----------

export const RCODE_NAMES: Record<number, string> = {
	0: 'NOERROR',
	1: 'FORMERR',
	2: 'SERVFAIL',
	3: 'NXDOMAIN',
	4: 'NOTIMP',
	5: 'REFUSED',
};

export const rcodeName = (status: number) => RCODE_NAMES[status] ?? `RCODE ${status}`;

/** Significado en lenguaje claro de un código de respuesta. */
export function explainStatus(status: number, hasData: boolean): string {
	switch (status) {
		case 0:
			return hasData ? 'Respuesta correcta.' : 'El nombre existe, pero no tiene registros de este tipo.';
		case 1:
			return 'El resolutor no ha entendido la consulta.';
		case 2:
			return 'El servidor DNS del dominio ha fallado, a menudo por DNSSEC mal configurado.';
		case 3:
			return 'El dominio no existe.';
		case 4:
			return 'El servidor no admite este tipo de consulta.';
		case 5:
			return 'El servidor se ha negado a responder.';
		default:
			return 'Respuesta DNS no habitual.';
	}
}

/** Mensaje de un error de consulta (de red, no de DNS). */
export function explainError(error: QueryError, resolverName: string): string {
	switch (error.kind) {
		case 'timeout':
			return `${resolverName} no ha respondido a tiempo.`;
		case 'network':
			return `No se ha podido conectar con ${resolverName}. Revisa tu conexión o si algo bloquea la petición.`;
		case 'http':
			return `${resolverName} ha devuelto un error HTTP ${error.httpStatus ?? ''}.`.replace(' .', '.');
		case 'invalid':
			return `${resolverName} ha dado una respuesta que no se entiende.`;
		case 'limit':
			return 'Se ha alcanzado el límite de consultas de este análisis.';
		case 'aborted':
			return 'Consulta cancelada.';
	}
}

// ---------- URL y lectura de la respuesta ----------

/** URL de la consulta: solo el nombre y el tipo. */
export function buildDohUrl(resolver: Pick<Resolver, 'url'>, name: string, type: RecordType): string {
	const params = new URLSearchParams({ name, type });
	return `${resolver.url}?${params.toString()}`;
}

const stripDot = (name: string) => (name.length > 1 ? name.replace(/\.$/, '') : name);

function readRecords(value: unknown): DnsRecord[] {
	if (!Array.isArray(value)) return [];
	const out: DnsRecord[] = [];
	for (const item of value) {
		if (!item || typeof item !== 'object') continue;
		const r = item as Record<string, unknown>;
		if (typeof r.name !== 'string' || typeof r.type !== 'number' || typeof r.data !== 'string') continue;
		out.push({
			name: stripDot(r.name).toLowerCase(),
			type: typeName(r.type),
			ttl: typeof r.TTL === 'number' && r.TTL >= 0 ? Math.floor(r.TTL) : 0,
			data: r.data,
		});
	}
	return out;
}

/** Lee una respuesta JSON de Cloudflare o Google. `null` si no tiene la forma esperada. */
export function parseDohJson(json: unknown): DnsResponse | null {
	if (!json || typeof json !== 'object') return null;
	const j = json as Record<string, unknown>;
	if (typeof j.Status !== 'number') return null;
	let comment: string | null = null;
	if (typeof j.Comment === 'string') comment = j.Comment;
	else if (Array.isArray(j.Comment)) comment = j.Comment.filter((c) => typeof c === 'string').join(' ');
	return {
		status: j.Status,
		ad: j.AD === true,
		truncated: j.TC === true,
		answers: readRecords(j.Answer),
		authority: readRecords(j.Authority),
		comment: comment || null,
	};
}

/** Registros de la respuesta del tipo pedido (sin los CNAME de la cadena). */
export const answersOfType = (response: DnsResponse, type: string) => response.answers.filter((a) => a.type === type);

// ---------- TXT ----------

/**
 * Une un TXT partido en varias cadenas. Cloudflare lo da entrecomillado («"v=spf1 " "include:…"»)
 * y Google ya unido y sin comillas. Admite los escapes \" \\ y \DDD.
 */
export function parseTxtData(data: string): string {
	const text = data.trim();
	if (!text.startsWith('"')) return text;
	const parts: string[] = [];
	let i = 0;
	while (i < text.length) {
		while (i < text.length && /\s/.test(text[i])) i++;
		if (text[i] !== '"') {
			// Texto fuera de comillas: se añade tal cual hasta el siguiente espacio.
			const start = i;
			while (i < text.length && !/\s/.test(text[i])) i++;
			parts.push(text.slice(start, i));
			continue;
		}
		i++;
		let current = '';
		const bytes: number[] = [];
		const flush = () => {
			if (bytes.length) {
				current += new TextDecoder().decode(new Uint8Array(bytes));
				bytes.length = 0;
			}
		};
		while (i < text.length && text[i] !== '"') {
			if (text[i] === '\\' && i + 1 < text.length) {
				const ddd = /^\d{3}/.exec(text.slice(i + 1, i + 4));
				if (ddd) {
					bytes.push(Number(ddd[0]) & 0xff);
					i += 4;
					continue;
				}
				flush();
				current += text[i + 1];
				i += 2;
				continue;
			}
			flush();
			current += text[i];
			i++;
		}
		flush();
		parts.push(current);
		i++;
	}
	return parts.join('');
}

// ---------- Consulta con tiempo máximo y reintento ----------

export interface QueryOptions {
	timeoutMs?: number;
	/** Reintentos ante errores de red, tiempo agotado o 5xx. */
	retries?: number;
	/** Espera base entre intentos (se multiplica por el número de intento). */
	backoffMs?: number;
	signal?: AbortSignal;
	/** Inyectable en los tests. */
	sleep?: (ms: number) => Promise<void>;
	now?: () => number;
}

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const defaultNow = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());

async function attempt(
	fetchFn: FetchFn,
	resolver: Pick<Resolver, 'url' | 'headers'>,
	name: string,
	type: RecordType,
	timeoutMs: number,
	outer?: AbortSignal,
): Promise<{ response?: DnsResponse; error?: QueryError }> {
	const controller = new AbortController();
	let timedOut = false;
	const timer = setTimeout(() => {
		timedOut = true;
		controller.abort();
	}, timeoutMs);
	const onAbort = () => controller.abort();
	outer?.addEventListener('abort', onAbort);
	try {
		const res = await fetchFn(buildDohUrl(resolver, name, type), {
			method: 'GET',
			headers: { ...resolver.headers },
			credentials: 'omit',
			referrerPolicy: 'no-referrer',
			cache: 'no-store',
			mode: 'cors',
			redirect: 'error',
			signal: controller.signal,
		});
		if (!res.ok) return { error: { kind: 'http', httpStatus: res.status, message: `HTTP ${res.status}` } };
		let json: unknown;
		try {
			json = await res.json();
		} catch {
			return { error: { kind: 'invalid', message: 'La respuesta no es JSON.' } };
		}
		const parsed = parseDohJson(json);
		if (!parsed) return { error: { kind: 'invalid', message: 'La respuesta no tiene el formato esperado.' } };
		return { response: parsed };
	} catch {
		if (timedOut) return { error: { kind: 'timeout', message: `Sin respuesta en ${timeoutMs / 1000} s.` } };
		if (outer?.aborted) return { error: { kind: 'aborted', message: 'Cancelada.' } };
		return { error: { kind: 'network', message: 'Error de red.' } };
	} finally {
		clearTimeout(timer);
		outer?.removeEventListener('abort', onAbort);
	}
}

const isRetryable = (e: QueryError) =>
	e.kind === 'network' || e.kind === 'timeout' || (e.kind === 'http' && (e.httpStatus ?? 0) >= 500);

/** Una consulta con tiempo máximo y reintento con espera progresiva. */
export async function dohQuery(
	fetchFn: FetchFn,
	resolver: Pick<Resolver, 'url' | 'headers'>,
	name: string,
	type: RecordType,
	options: QueryOptions = {},
): Promise<QueryResult> {
	const { timeoutMs = 5000, retries = 1, backoffMs = 400, signal, sleep = defaultSleep, now = defaultNow } = options;
	const start = now();
	let attempts = 0;
	let lastError: QueryError = { kind: 'network', message: 'Error de red.' };
	while (attempts <= retries) {
		if (attempts > 0) await sleep(backoffMs * attempts);
		if (signal?.aborted) break;
		attempts++;
		const result = await attempt(fetchFn, resolver, name, type, timeoutMs, signal);
		if (result.response) return { ok: true, response: result.response, ms: Math.round(now() - start), attempts, cached: false };
		lastError = result.error!;
		if (!isRetryable(lastError)) break;
	}
	return { ok: false, error: lastError, ms: Math.round(now() - start), attempts, cached: false };
}

// ---------- Sesión: caché en memoria y límite de consultas ----------

export interface QueryEvent {
	id: number;
	phase: 'start' | 'end';
	name: string;
	type: RecordType;
	result?: QueryResult;
}

export interface SessionOptions extends QueryOptions {
	/** Máximo de consultas de red por análisis. */
	limit?: number;
	onEvent?: (event: QueryEvent) => void;
}

export interface DnsSession {
	resolver: Resolver;
	query(name: string, type: RecordType): Promise<QueryResult>;
	/** Consultas de red hechas (sin contar las reutilizadas). */
	readonly count: number;
	readonly limit: number;
	/** Cuántas han fallado por red o por el resolutor (no por DNS). */
	readonly failures: number;
}

export const DEFAULT_QUERY_LIMIT = 60;

/**
 * Sesión de un análisis. La caché vive solo en memoria y se descarta al empezar otro análisis
 * (basta con crear otra sesión): no se guarda nada en el navegador.
 */
export function createSession(fetchFn: FetchFn, resolver: Resolver, options: SessionOptions = {}): DnsSession {
	const { limit = DEFAULT_QUERY_LIMIT, onEvent, ...queryOptions } = options;
	const cache = new Map<string, Promise<QueryResult>>();
	let count = 0;
	let failures = 0;
	let nextId = 1;
	return {
		resolver,
		get count() {
			return count;
		},
		get failures() {
			return failures;
		},
		limit,
		query(name: string, type: RecordType) {
			const key = `${name.toLowerCase().replace(/\.$/, '')}|${type}`;
			const hit = cache.get(key);
			if (hit) return hit.then((r) => ({ ...r, cached: true }));
			if (count >= limit) {
				const limited: QueryResult = {
					ok: false,
					error: { kind: 'limit', message: `Límite de ${limit} consultas por análisis.` },
					ms: 0,
					attempts: 0,
					cached: false,
				};
				return Promise.resolve(limited);
			}
			count++;
			const id = nextId++;
			onEvent?.({ id, phase: 'start', name, type });
			const promise = dohQuery(fetchFn, resolver, name, type, queryOptions).then((result) => {
				if (!result.ok && result.error.kind !== 'aborted') failures++;
				onEvent?.({ id, phase: 'end', name, type, result });
				return result;
			});
			cache.set(key, promise);
			return promise;
		},
	};
}
