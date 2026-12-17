/**
 * DKIM (RFC 6376): como los selectores no se pueden listar, se prueban los que indica el usuario.
 * Se muestra si existe la clave, su tipo y su longitud aproximada.
 */
import { finding, type Finding, type Severity } from './findings';
import { isLookupError, lookupTxt, type QueryFn } from './records';

/** Selectores habituales: Microsoft 365, Google Workspace y genéricos. */
export const COMMON_SELECTORS: readonly { selector: string; hint: string }[] = [
	{ selector: 'selector1', hint: 'Microsoft 365' },
	{ selector: 'selector2', hint: 'Microsoft 365' },
	{ selector: 'google', hint: 'Google Workspace' },
	{ selector: 'default', hint: 'Genérico' },
	{ selector: 'k1', hint: 'Mailchimp y otros' },
	{ selector: 's1', hint: 'Genérico' },
	{ selector: 's2', hint: 'Genérico' },
];

export const DEFAULT_SELECTORS = ['selector1', 'selector2', 'google'];

export type DkimStatus = 'ok' | 'weak' | 'revoked' | 'missing' | 'no-key' | 'invalid' | 'error';

export interface DkimResult {
	selector: string;
	name: string;
	status: DkimStatus;
	severity: Severity;
	message: string;
	/** Destino del CNAME (Microsoft 365 publica DKIM así). */
	cname: string | null;
	keyType: string | null;
	bits: number | null;
	testing: boolean;
	record: string | null;
}

/** Lee las etiquetas de un registro DKIM. */
export function parseDkimTags(record: string): Record<string, string> {
	const tags: Record<string, string> = {};
	for (const part of record.split(';')) {
		const eq = part.indexOf('=');
		if (eq < 1) continue;
		tags[part.slice(0, eq).trim().toLowerCase()] = part.slice(eq + 1).replace(/\s+/g, '');
	}
	return tags;
}

export const isDkimRecord = (txt: string) => /(^|;)\s*v\s*=\s*DKIM1\s*(;|$)/i.test(txt) || /(^|;)\s*p\s*=/i.test(txt);

function base64ToBytes(b64: string): Uint8Array | null {
	try {
		const bin = atob(b64.replace(/\s+/g, ''));
		const out = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
		return out;
	} catch {
		return null;
	}
}

interface Tlv {
	tag: number;
	start: number;
	end: number;
}

function readTlv(b: Uint8Array, pos: number): Tlv | null {
	if (pos + 2 > b.length) return null;
	const tag = b[pos];
	let len = b[pos + 1];
	let start = pos + 2;
	if (len & 0x80) {
		const n = len & 0x7f;
		if (n < 1 || n > 4 || start + n > b.length) return null;
		len = 0;
		for (let i = 0; i < n; i++) len = len * 256 + b[start + i];
		start += n;
	}
	if (start + len > b.length) return null;
	return { tag, start, end: start + len };
}

/** Bits del módulo de una clave RSA en DER (SubjectPublicKeyInfo o RSAPublicKey). */
export function rsaKeyBits(b64: string): number | null {
	const b = base64ToBytes(b64);
	if (!b || !b.length) return null;
	const outer = readTlv(b, 0);
	if (!outer || outer.tag !== 0x30) return null;
	let first = readTlv(b, outer.start);
	if (!first) return null;
	let modulus: Tlv | null = null;
	if (first.tag === 0x02) {
		modulus = first; // RSAPublicKey: SEQUENCE { n, e }
	} else if (first.tag === 0x30) {
		const bitString = readTlv(b, first.end);
		if (!bitString || bitString.tag !== 0x03) return null;
		const inner = readTlv(b, bitString.start + 1);
		if (!inner || inner.tag !== 0x30) return null;
		first = readTlv(b, inner.start);
		if (!first || first.tag !== 0x02) return null;
		modulus = first;
	}
	if (!modulus) return null;
	let i = modulus.start;
	while (i < modulus.end && b[i] === 0) i++;
	if (i >= modulus.end) return null;
	return (modulus.end - i - 1) * 8 + (32 - Math.clz32(b[i]));
}

/** Interpreta un registro DKIM ya encontrado. */
export function evaluateDkim(selector: string, name: string, record: string, cname: string | null = null): DkimResult {
	const tags = parseDkimTags(record);
	const keyType = (tags.k ?? 'rsa').toLowerCase();
	const testing = (tags.t ?? '').split(':').includes('y');
	const base = { selector, name, cname, keyType, testing, record };
	if (!('p' in tags)) return { ...base, status: 'invalid', severity: 'error', message: 'El registro no tiene clave pública (p=).', bits: null };
	if (tags.p === '') return { ...base, status: 'revoked', severity: 'warn', message: 'La clave está revocada (p= vacío): este selector ya no firma correos.', bits: null };
	let bits: number | null = null;
	if (keyType === 'rsa') bits = rsaKeyBits(tags.p);
	else if (keyType === 'ed25519') bits = base64ToBytes(tags.p)?.length === 32 ? 256 : null;
	if (bits === null) return { ...base, status: 'invalid', severity: 'error', message: 'La clave pública no se puede leer: revisa que esté completa.', bits };
	if (keyType === 'rsa' && bits < 1024) {
		return { ...base, status: 'weak', severity: 'error', message: `Clave RSA de ${bits} bits: es demasiado corta y muchos servidores la rechazan. Usa 2048.`, bits };
	}
	if (keyType === 'rsa' && bits <= 1024) {
		return { ...base, status: 'weak', severity: 'warn', message: `Clave RSA de ${bits} bits: funciona, pero es débil. Rota a una de 2048 bits.`, bits };
	}
	return {
		...base,
		status: 'ok',
		severity: 'ok',
		message: `Clave ${keyType.toUpperCase()} de ${bits} bits.${testing ? ' Marcada en modo de pruebas (t=y).' : ''}`,
		bits,
	};
}

/** Busca la clave de un selector. */
export async function checkDkim(query: QueryFn, domain: string, selector: string): Promise<DkimResult> {
	const name = `${selector}._domainkey.${domain}`;
	const empty = { selector, name, cname: null, keyType: null, bits: null, testing: false, record: null };
	const txt = await lookupTxt(query, name);
	if (isLookupError(txt.status)) return { ...empty, status: 'error', severity: 'error', message: `No se ha podido consultar: ${txt.message}` };
	const record = txt.texts.find(isDkimRecord);
	if (!record) {
		if (txt.cname) {
			return {
				...empty,
				cname: txt.cname,
				status: 'no-key',
				severity: 'warn',
				message: `Apunta a ${txt.cname}, pero allí no hay clave: DKIM no está activado en el proveedor.`,
			};
		}
		return { ...empty, status: 'missing', severity: 'missing', message: 'No existe este selector.' };
	}
	return evaluateDkim(selector, name, record, txt.cname);
}

/** Normaliza lo que escribe el usuario: «selector1, google» → ['selector1', 'google']. */
export function parseSelectors(text: string): string[] {
	const out: string[] = [];
	for (const raw of text.split(/[\s,;]+/)) {
		const s = raw.trim().toLowerCase().replace(/\._domainkey.*$/, '');
		if (s && /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(s) && s.length <= 63 && !out.includes(s)) out.push(s);
	}
	return out.slice(0, 10);
}

/** Resumen de DKIM para la lista de problemas. */
export function dkimFindings(results: DkimResult[]): Finding[] {
	const found = results.filter((r) => r.status === 'ok' || r.status === 'weak' || r.status === 'revoked' || r.status === 'invalid');
	const out: Finding[] = [];
	for (const r of results) {
		if (r.severity === 'error' || r.severity === 'warn') out.push(finding(r.severity, 'DKIM', `${r.selector}: ${r.message}`));
	}
	if (!results.some((r) => r.status === 'ok' || r.status === 'weak')) {
		out.push(
			finding(
				'warn',
				'DKIM',
				found.length
					? 'Ninguno de los selectores probados tiene una clave válida.'
					: `No hemos encontrado DKIM con los selectores probados (${results.map((r) => r.selector).join(', ') || 'ninguno'}). Si sabes cuál usa tu proveedor, escríbelo.`,
			),
		);
	} else {
		out.push(finding('ok', 'DKIM', `Hay clave DKIM en ${results.filter((r) => r.status === 'ok' || r.status === 'weak').map((r) => r.selector).join(', ')}.`));
	}
	return out;
}

/** Prueba varios selectores en paralelo. */
export const analyzeDkim = (query: QueryFn, domain: string, selectors: string[]) => Promise.all(selectors.map((s) => checkDkim(query, domain, s)));
