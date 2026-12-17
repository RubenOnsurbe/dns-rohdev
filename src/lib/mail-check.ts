/**
 * Diagnóstico de correo de un dominio: MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT y BIMI.
 * Las comprobaciones independientes se lanzan en paralelo.
 */
import { analyzeDmarc, type DmarcAnalysis } from './dmarc';
import { analyzeDkim, dkimFindings, type DkimResult } from './dkim';
import { bySeverity, finding, type Finding, type Severity } from './findings';
import { parseIpv4 } from './ipv4';
import { parseIpv6 } from './ipv6';
import { answersOfType } from './doh';
import { formatValue, isLookupError, lookupTxt, stripDot, type QueryFn } from './records';
import { analyzeSpf, type SpfAnalysis } from './spf';

export interface MxHost {
	priority: number;
	host: string;
	/** El MX apunta a una IP (no permitido). */
	isIp: boolean;
	/** El nombre del MX es un alias (CNAME). */
	cname: string | null;
	ips: string[];
	resolves: boolean | null;
}

export interface MxAnalysis {
	hosts: MxHost[];
	nullMx: boolean;
	findings: Finding[];
	unavailable: boolean;
}

export interface ExtraCheck {
	id: 'mta-sts' | 'tls-rpt' | 'bimi';
	label: string;
	name: string;
	severity: Severity;
	record: string | null;
	message: string;
}

export interface MailScore {
	errors: number;
	warnings: number;
	headline: string;
	label: string;
	severity: Severity;
}

export interface MailReport {
	domain: string;
	mx: MxAnalysis;
	spf: SpfAnalysis;
	dmarc: DmarcAnalysis;
	dkim: DkimResult[];
	extras: ExtraCheck[];
	/** Todos los hallazgos, ordenados por gravedad. */
	findings: Finding[];
	score: MailScore;
}

const MAX_MX_HOSTS = 5;

export async function analyzeMx(query: QueryFn, domain: string): Promise<MxAnalysis> {
	const q = await query(domain, 'MX');
	if (!q.ok) return { hosts: [], nullMx: false, unavailable: true, findings: [finding('error', 'MX', `No se han podido consultar los MX: ${q.error.message}`)] };
	if (q.response.status === 3) return { hosts: [], nullMx: false, unavailable: false, findings: [finding('error', 'MX', 'El dominio no existe (NXDOMAIN).')] };
	if (q.response.status !== 0) return { hosts: [], nullMx: false, unavailable: false, findings: [finding('error', 'MX', 'El servidor DNS del dominio ha fallado al dar los MX.')] };
	const rows = answersOfType(q.response, 'MX')
		.map((a) => formatValue('MX', a.data))
		.sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0));
	if (rows.length === 0) {
		return {
			hosts: [],
			nullMx: false,
			unavailable: false,
			findings: [finding('error', 'MX', 'No hay registros MX: el dominio no puede recibir correo (algunos servidores usarían su registro A, pero no es fiable).')],
		};
	}
	if (rows.length === 1 && rows[0].value === '.') {
		return { hosts: [], nullMx: true, unavailable: false, findings: [finding('info', 'MX', 'MX nulo: el dominio declara que no recibe correo (RFC 7505).')] };
	}
	const findings: Finding[] = [];
	const hosts = await Promise.all(
		rows.slice(0, MAX_MX_HOSTS).map(async (row): Promise<MxHost> => {
			const host = stripDot(row.value).toLowerCase();
			const isIp = parseIpv4(host).ok || (host.includes(':') && parseIpv6(host).ok);
			if (isIp) return { priority: row.priority ?? 0, host, isIp, cname: null, ips: [], resolves: null };
			const [a, aaaa] = await Promise.all([query(host, 'A'), query(host, 'AAAA')]);
			const ips: string[] = [];
			let cname: string | null = null;
			let failed = false;
			for (const r of [a, aaaa]) {
				if (!r.ok) {
					failed = true;
					continue;
				}
				ips.push(...r.response.answers.filter((x) => x.type === 'A' || x.type === 'AAAA').map((x) => x.data));
				const alias = r.response.answers.find((x) => x.type === 'CNAME' && x.name === host);
				if (alias) cname = stripDot(alias.data);
			}
			return { priority: row.priority ?? 0, host, isIp, cname, ips, resolves: failed && !ips.length ? null : ips.length > 0 };
		}),
	);
	for (const h of hosts) {
		if (h.isIp) findings.push(finding('error', 'MX', `El MX apunta a una IP (${h.host}). Tiene que apuntar a un nombre que tenga registro A o AAAA.`));
		else if (h.resolves === false) findings.push(finding('error', 'MX', `${h.host} no resuelve a ninguna IP: el correo dirigido a él no se puede entregar.`));
		else if (h.resolves === null) findings.push(finding('warn', 'MX', `No se ha podido comprobar si ${h.host} resuelve.`));
		if (h.cname) findings.push(finding('warn', 'MX', `${h.host} es un alias (CNAME de ${h.cname}). Un MX no debe apuntar a un CNAME (RFC 2181): usa el nombre final.`));
	}
	if (rows.length > MAX_MX_HOSTS) findings.push(finding('info', 'MX', `Hay ${rows.length} MX; solo comprobamos los ${MAX_MX_HOSTS} primeros.`));
	if (!findings.some((f) => f.severity === 'error' || f.severity === 'warn')) {
		findings.push(finding('ok', 'MX', `${hosts.length === 1 ? 'El MX apunta' : `Los ${hosts.length} MX apuntan`} a nombres que resuelven.`));
	}
	return { hosts, nullMx: false, unavailable: false, findings };
}

const EXTRAS: { id: ExtraCheck['id']; label: string; prefix: string; pattern: RegExp; present: string; absent: string }[] = [
	{
		id: 'mta-sts',
		label: 'MTA-STS',
		prefix: '_mta-sts',
		pattern: /^v=STSv1\s*;/i,
		present: 'Publicado: obliga a los servidores a entregarte el correo cifrado (falta revisar la política en https://mta-sts.…, que no consultamos).',
		absent: 'Opcional. Obliga a que el correo que recibes llegue cifrado.',
	},
	{
		id: 'tls-rpt',
		label: 'TLS-RPT',
		prefix: '_smtp._tls',
		pattern: /^v=TLSRPTv1\s*;/i,
		present: 'Publicado: recibes informes de los problemas de cifrado al entregarte correo.',
		absent: 'Opcional. Sirve para recibir informes de fallos de cifrado.',
	},
	{
		id: 'bimi',
		label: 'BIMI',
		prefix: 'default._bimi',
		pattern: /^v=BIMI1\s*;/i,
		present: 'Publicado: algunos programas de correo mostrarán tu logo junto a tus mensajes.',
		absent: 'Opcional. Muestra tu logo en algunos programas de correo; exige DMARC en quarantine o reject.',
	},
];

async function checkExtra(query: QueryFn, domain: string, def: (typeof EXTRAS)[number]): Promise<ExtraCheck> {
	const name = `${def.prefix}.${domain}`;
	const txt = await lookupTxt(query, name);
	if (isLookupError(txt.status)) return { id: def.id, label: def.label, name, severity: 'warn', record: null, message: `No se ha podido consultar: ${txt.message}` };
	const record = txt.texts.find((t) => def.pattern.test(t)) ?? null;
	return record
		? { id: def.id, label: def.label, name, severity: 'ok', record, message: def.present }
		: { id: def.id, label: def.label, name, severity: 'missing', record: null, message: def.absent };
}

/** Puntuación resumen con una frase. */
export function scoreMail(findings: Finding[]): MailScore {
	const errors = findings.filter((f) => f.severity === 'error').length;
	const warnings = findings.filter((f) => f.severity === 'warn').length;
	if (errors === 0 && warnings === 0) return { errors, warnings, headline: 'Tu dominio está bien protegido.', label: 'Protegido', severity: 'ok' };
	if (errors === 0) {
		return {
			errors,
			warnings,
			headline: `Tu dominio está protegido, pero hay ${warnings} ${warnings === 1 ? 'cosa que mejorar' : 'cosas que mejorar'}.`,
			label: 'Mejorable',
			severity: 'warn',
		};
	}
	return {
		errors,
		warnings,
		headline: errors === 1 ? 'Falta 1 cosa importante.' : `Faltan ${errors} cosas importantes.`,
		label: 'En riesgo',
		severity: 'error',
	};
}

export async function runMailCheck(query: QueryFn, domain: string, selectors: string[]): Promise<MailReport> {
	const [mx, spf, dmarc, dkim, ...extras] = await Promise.all([
		analyzeMx(query, domain),
		analyzeSpf(query, domain),
		analyzeDmarc(query, domain),
		analyzeDkim(query, domain, selectors),
		...EXTRAS.map((def) => checkExtra(query, domain, def)),
	]);
	return buildMailReport(domain, mx, spf, dmarc, dkim, extras);
}

/** Junta los hallazgos y calcula la puntuación (también al repetir solo DKIM). */
export function buildMailReport(domain: string, mx: MxAnalysis, spf: SpfAnalysis, dmarc: DmarcAnalysis, dkim: DkimResult[], extras: ExtraCheck[]): MailReport {
	// Dominio que no recibe (MX nulo) ni envía correo (SPF «v=spf1 -all»): DKIM no hace falta
	// y las claves revocadas son lo correcto. Los informes DMARC pasan a ser opcionales.
	const parked = isParked(mx, spf);
	const dkimList = parked
		? [finding('info', 'DKIM', 'El dominio no envía correo, así que no necesita DKIM (las claves revocadas son lo correcto).')]
		: dkimFindings(dkim);
	const dmarcList = parked ? dmarc.findings.map((f) => (f.severity === 'warn' && f.message.startsWith('No hay rua') ? { ...f, severity: 'info' as const } : f)) : dmarc.findings;
	const parkedNote = parked ? [finding('ok', 'Correo', 'El dominio declara que no envía ni recibe correo (MX nulo y SPF -all). Es la configuración recomendada para dominios sin correo.')] : [];
	const findings = [...parkedNote, ...mx.findings, ...spf.findings, ...dmarcList, ...dkimList].sort(bySeverity);
	return { domain, mx, spf, dmarc, dkim, extras, findings, score: scoreMail(findings) };
}

/** ¿El dominio declara que no envía ni recibe correo? */
export function isParked(mx: MxAnalysis, spf: SpfAnalysis): boolean {
	const terms = spf.tree?.terms ?? [];
	return mx.nullMx && spf.records.length === 1 && terms.length === 1 && terms[0].name === 'all' && terms[0].qualifier === '-';
}
