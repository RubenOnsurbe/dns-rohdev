/**
 * SPF (RFC 7208): lectura del registro, explicación de cada mecanismo y recuento
 * recursivo de consultas DNS siguiendo include y redirect (límite de 10).
 */
import { finding, type Finding } from './findings';
import { parseIpv4 } from './ipv4';
import { parseIpv6 } from './ipv6';
import { isLookupError, lookupTxt, type QueryFn } from './records';

export const SPF_LOOKUP_LIMIT = 10;
/** Pasado este recuento ya no se siguen más include: el resultado ya es error. */
const FOLLOW_LIMIT = 20;
const MAX_DEPTH = 10;

export type SpfQualifier = '+' | '-' | '~' | '?';

export interface SpfTerm {
	raw: string;
	kind: 'mechanism' | 'modifier' | 'unknown';
	qualifier: SpfQualifier;
	/** include, a, mx, ip4, ip6, ptr, exists, all, redirect, exp… */
	name: string;
	value: string | null;
	/** Consultas DNS que cuesta este término (RFC 7208, 4.6.4). */
	lookups: number;
	explanation: string;
	problem: string | null;
}

export interface SpfNode {
	domain: string;
	via: 'include' | 'redirect' | null;
	record: string | null;
	terms: SpfTerm[];
	children: SpfNode[];
	/** Consultas de este registro (sin contar los hijos). */
	lookups: number;
	error: string | null;
	/** No se ha seguido (bucle, macros o recuento ya superado). */
	skipped: string | null;
}

export interface SpfAnalysis {
	domain: string;
	/** Todos los TXT que empiezan por v=spf1. */
	records: string[];
	tree: SpfNode | null;
	totalLookups: number;
	allQualifier: SpfQualifier | null;
	findings: Finding[];
	/** El fallo es de red o del resolutor: no se pudo comprobar. */
	unavailable: boolean;
}

const QUALIFIER_TEXT: Record<SpfQualifier, string> = {
	'+': 'autorizar (pass)',
	'-': 'rechazar (fail)',
	'~': 'marcar como sospechoso (softfail)',
	'?': 'no decir nada (neutral)',
};

export const isSpfRecord = (txt: string) => /^v=spf1(\s|$)/i.test(txt.trim());

const MECHANISMS = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);
const COSTLY = new Set(['include', 'a', 'mx', 'ptr', 'exists']);

function explain(name: string, value: string | null, q: SpfQualifier, domain: string): string {
	const target = value ?? domain;
	switch (name) {
		case 'include':
			return `Autoriza los servidores que ${value} permite en su propio SPF.`;
		case 'a':
			return `Autoriza las IPs de los registros A y AAAA de ${target}.`;
		case 'mx':
			return `Autoriza los servidores de correo entrante (MX) de ${target}.`;
		case 'ip4':
		case 'ip6':
			return `Autoriza ${value?.includes('/') ? 'la red' : 'la IP'} ${value}.`;
		case 'exists':
			return `Autoriza si existe el nombre ${value}. Se usa con macros.`;
		case 'ptr':
			return 'Autoriza por DNS inverso. Desaconsejado: es lento y poco fiable.';
		case 'all':
			return `Para todo lo demás: ${QUALIFIER_TEXT[q]}.`;
		case 'redirect':
			return `Usa el SPF de ${value} en lugar de este.`;
		case 'exp':
			return 'Texto de explicación para los rechazos.';
		default:
			return 'Término desconocido.';
	}
}

/** Lee un registro SPF término a término. */
export function parseSpf(record: string, domain = 'el dominio'): SpfTerm[] {
	const parts = record.trim().split(/\s+/).slice(1);
	return parts.map<SpfTerm>((raw) => {
		const modifier = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(raw);
		if (modifier) {
			const name = modifier[1].toLowerCase();
			const value = modifier[2];
			const known = name === 'redirect' || name === 'exp';
			return {
				raw,
				kind: known ? 'modifier' : 'unknown',
				qualifier: '+',
				name,
				value,
				lookups: name === 'redirect' ? 1 : 0,
				explanation: known ? explain(name, value, '+', domain) : `Modificador «${name}» desconocido: se ignora.`,
				problem: !value ? `«${raw}» no tiene valor.` : null,
			};
		}
		const m = /^([+\-~?]?)([a-z0-9]+)(?:[:/](.*))?$/i.exec(raw);
		const qualifier = ((m?.[1] || '+') as SpfQualifier);
		const name = (m?.[2] ?? raw).toLowerCase();
		let value: string | null = m?.[3] ?? null;
		// a/24 y mx/24: lo que va tras «/» es un prefijo, no un dominio.
		if ((name === 'a' || name === 'mx') && raw.toLowerCase().startsWith(`${m?.[1] ?? ''}${name}/`)) value = null;
		if (!m || !MECHANISMS.has(name)) {
			return { raw, kind: 'unknown', qualifier, name, value, lookups: 0, explanation: 'Mecanismo desconocido.', problem: `«${raw}» no es un mecanismo SPF válido: SPF da error (permerror).` };
		}
		let problem: string | null = null;
		if ((name === 'include' || name === 'exists') && !value) problem = `«${raw}» necesita un dominio.`;
		if (name === 'ip4' && (!value || !parseIpv4(value.split('/')[0]).ok || Number(value.split('/')[1] ?? 32) > 32)) problem = `«${raw}» no es una IPv4 válida.`;
		if (name === 'ip6' && (!value || !parseIpv6(value.split('/')[0]).ok || Number(value.split('/')[1] ?? 128) > 128)) problem = `«${raw}» no es una IPv6 válida.`;
		if (name === 'ptr') problem = 'ptr está desaconsejado (RFC 7208): quítalo y usa ip4, ip6 o include.';
		return { raw, kind: 'mechanism', qualifier, name, value, lookups: COSTLY.has(name) ? 1 : 0, explanation: explain(name, value, qualifier, domain), problem };
	});
}

interface Walk {
	total: number;
	findings: Finding[];
	unavailable: boolean;
}

async function expand(query: QueryFn, domain: string, via: SpfNode['via'], stack: string[], walk: Walk): Promise<SpfNode> {
	const node: SpfNode = { domain, via, record: null, terms: [], children: [], lookups: 0, error: null, skipped: null };
	const txt = await lookupTxt(query, domain);
	if (isLookupError(txt.status)) {
		node.error = `No se ha podido consultar el SPF de ${domain}: ${txt.message}`;
		if (txt.status === 'error') walk.unavailable = true;
		return node;
	}
	const spf = txt.texts.filter(isSpfRecord);
	if (spf.length === 0) {
		node.error = via ? `${domain} no tiene registro SPF: este ${via} da error (permerror).` : null;
		return node;
	}
	if (spf.length > 1) node.error = `${domain} tiene ${spf.length} registros SPF: SPF da error (permerror).`;
	node.record = spf[0];
	node.terms = parseSpf(spf[0], domain);
	node.lookups = node.terms.reduce((n, t) => n + t.lookups, 0);
	walk.total += node.lookups;

	const follow = node.terms.filter((t) => (t.name === 'include' || t.name === 'redirect') && t.value && !t.problem);
	const hasAll = node.terms.some((t) => t.name === 'all');
	node.children = await Promise.all(
		follow
			// redirect se ignora si hay all (RFC 7208, 6.1).
			.filter((t) => !(t.name === 'redirect' && hasAll))
			.map(async (t) => {
				const target = t.value!.toLowerCase().replace(/\.$/, '');
				const childVia = t.name as 'include' | 'redirect';
				const stub: SpfNode = { domain: target, via: childVia, record: null, terms: [], children: [], lookups: 0, error: null, skipped: null };
				if (target.includes('%')) return { ...stub, skipped: 'Usa macros: depende de cada correo, así que no lo seguimos.' };
				if (stack.includes(target)) {
					return { ...stub, error: `Bucle de include: ${[...stack, target].join(' → ')}. SPF da error (permerror).` };
				}
				if (stack.length >= MAX_DEPTH) return { ...stub, skipped: 'Demasiados niveles de include: no seguimos.' };
				if (walk.total > FOLLOW_LIMIT) return { ...stub, skipped: 'El recuento ya supera de sobra el límite: no seguimos.' };
				return expand(query, target, childVia, [...stack, target], walk);
			}),
	);
	return node;
}

function collectNodeFindings(node: SpfNode, out: Finding[]): void {
	if (node.error && node.via) out.push(finding('error', 'SPF', node.error));
	for (const t of node.terms) {
		if (t.problem && node.via === null) out.push(finding(t.name === 'ptr' ? 'warn' : 'error', 'SPF', t.problem));
		else if (t.problem && t.kind === 'unknown') out.push(finding('error', 'SPF', `En ${node.domain}: ${t.problem}`));
	}
	for (const c of node.children) collectNodeFindings(c, out);
}

/** Analiza el SPF de un dominio, siguiendo include y redirect. */
export async function analyzeSpf(query: QueryFn, domain: string): Promise<SpfAnalysis> {
	const txt = await lookupTxt(query, domain);
	const base: SpfAnalysis = { domain, records: [], tree: null, totalLookups: 0, allQualifier: null, findings: [], unavailable: false };
	if (isLookupError(txt.status)) {
		return { ...base, unavailable: true, findings: [finding('error', 'SPF', `No se ha podido consultar el SPF: ${txt.message}`)] };
	}
	const records = txt.texts.filter(isSpfRecord);
	if (records.length === 0) {
		return {
			...base,
			findings: [finding('error', 'SPF', 'No hay registro SPF: cualquiera puede enviar correo en nombre de tu dominio sin que se note.')],
		};
	}
	const walk: Walk = { total: 0, findings: [], unavailable: false };
	const tree = await expand(query, domain, null, [domain.toLowerCase()], walk);
	const findings: Finding[] = [];
	if (records.length > 1) {
		findings.push(finding('error', 'SPF', `Hay ${records.length} registros SPF. Solo puede haber uno: con varios, SPF da error (permerror). Únelos en uno.`));
	}
	findings.push(...walk.findings);
	collectNodeFindings(tree, findings);

	const total = walk.total;
	if (total > SPF_LOOKUP_LIMIT) {
		findings.push(finding('error', 'SPF', `Tu SPF necesita ${total} consultas DNS y el límite es ${SPF_LOOKUP_LIMIT} (RFC 7208). Al pasarse, SPF da error y tu correo puede ir a spam o rechazarse.`));
	} else if (total >= SPF_LOOKUP_LIMIT - 1) {
		findings.push(finding('warn', 'SPF', `Tu SPF necesita ${total} de ${SPF_LOOKUP_LIMIT} consultas DNS: estás al límite. Un include más lo romperá.`));
	} else {
		findings.push(finding('ok', 'SPF', `Tu SPF necesita ${total} de ${SPF_LOOKUP_LIMIT} consultas DNS.`));
	}

	// Calificador final: el all del registro, o el del redirect.
	let allTerm = tree.terms.find((t) => t.name === 'all') ?? null;
	if (!allTerm) {
		const redirect = tree.children.find((c) => c.via === 'redirect');
		allTerm = redirect?.terms.find((t) => t.name === 'all') ?? null;
	}
	const allQualifier = allTerm?.qualifier ?? null;
	const hasRedirect = tree.terms.some((t) => t.name === 'redirect');
	switch (allQualifier) {
		case '-':
			findings.push(finding('ok', 'SPF', 'Termina en -all: los servidores no autorizados se rechazan.'));
			break;
		case '~':
			findings.push(finding('ok', 'SPF', 'Termina en ~all: los servidores no autorizados se marcan como sospechosos. Con DMARC en quarantine o reject es suficiente.'));
			break;
		case '?':
			findings.push(finding('warn', 'SPF', 'Termina en ?all (neutral): no dice nada de los servidores no autorizados, así que no protege. Usa ~all o -all.'));
			break;
		case '+':
			findings.push(finding('error', 'SPF', 'Termina en +all: autoriza a cualquier servidor del mundo a enviar en tu nombre. Cámbialo a ~all o -all ya.'));
			break;
		default:
			if (!hasRedirect) findings.push(finding('warn', 'SPF', 'No termina en all: lo que no está autorizado queda como neutral. Añade ~all o -all al final.'));
	}
	return { domain, records, tree, totalLookups: total, allQualifier, findings, unavailable: walk.unavailable };
}

/** ¿El SPF (o alguno de sus include) incluye este dominio? */
export function spfIncludes(tree: SpfNode | null, domain: string): boolean {
	if (!tree) return false;
	const target = domain.toLowerCase();
	return tree.terms.some((t) => t.name === 'include' && t.value?.toLowerCase().replace(/\.$/, '') === target) || tree.children.some((c) => spfIncludes(c, domain));
}
