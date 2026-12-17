/**
 * DMARC (RFC 7489): busca _dmarc.dominio y, si no hay, sube por el árbol de nombres
 * (como hace DMARCbis) hasta el dominio de dos etiquetas. Interpreta cada etiqueta.
 */
import { finding, type Finding } from './findings';
import { isLookupError, lookupTxt, type QueryFn } from './records';

export type DmarcPolicy = 'none' | 'quarantine' | 'reject';

export interface DmarcRecord {
	tags: Record<string, string>;
	/** Etiquetas en el orden en que aparecen, para mostrarlas. */
	order: string[];
	errors: string[];
}

export interface DmarcAnalysis {
	domain: string;
	/** Nombre donde se encontró (_dmarc.…) o null. */
	foundAt: string | null;
	/** Se aplica el DMARC de un dominio superior. */
	inherited: boolean;
	records: string[];
	record: DmarcRecord | null;
	policy: DmarcPolicy | null;
	subdomainPolicy: DmarcPolicy | null;
	pct: number;
	adkim: 'r' | 's';
	aspf: 'r' | 's';
	rua: string[];
	ruf: string[];
	findings: Finding[];
	unavailable: boolean;
}

export const isDmarcRecord = (txt: string) => /^v\s*=\s*DMARC1\s*(;|$)/i.test(txt.trim());

const POLICIES = new Set(['none', 'quarantine', 'reject']);

/** Lee las etiquetas de un registro DMARC. */
export function parseDmarc(record: string): DmarcRecord {
	const tags: Record<string, string> = {};
	const order: string[] = [];
	const errors: string[] = [];
	const parts = record.split(';').map((p) => p.trim()).filter(Boolean);
	parts.forEach((part, i) => {
		const eq = part.indexOf('=');
		if (eq < 1) {
			errors.push(`«${part}» no tiene el formato etiqueta=valor.`);
			return;
		}
		const key = part.slice(0, eq).trim().toLowerCase();
		const value = part.slice(eq + 1).trim();
		if (i === 0 && (key !== 'v' || value.toUpperCase() !== 'DMARC1')) errors.push('El registro tiene que empezar por v=DMARC1.');
		if (key in tags) errors.push(`La etiqueta ${key} está repetida.`);
		tags[key] = value;
		order.push(key);
	});
	if (!('p' in tags)) errors.push('Falta la política (p=).');
	else if (!POLICIES.has(tags.p.toLowerCase())) errors.push(`La política «${tags.p}» no es válida: usa none, quarantine o reject.`);
	if ('sp' in tags && !POLICIES.has(tags.sp.toLowerCase())) errors.push(`La política de subdominios «${tags.sp}» no es válida.`);
	if ('pct' in tags && !/^(100|[1-9]?\d)$/.test(tags.pct)) errors.push(`pct=${tags.pct} no es válido: tiene que ser un número de 0 a 100.`);
	for (const k of ['adkim', 'aspf']) if (k in tags && !/^[rs]$/i.test(tags[k])) errors.push(`${k}=${tags[k]} no es válido: usa r (relajada) o s (estricta).`);
	return { tags, order, errors };
}

/** Explicación de cada etiqueta, para la tabla. */
export function explainTag(key: string, value: string): string {
	const v = value.toLowerCase();
	switch (key) {
		case 'v':
			return 'Versión de DMARC.';
		case 'p':
			return v === 'reject'
				? 'Política: rechazar los correos que suplantan el dominio.'
				: v === 'quarantine'
					? 'Política: mandar a spam los correos que suplantan el dominio.'
					: 'Política: no hacer nada, solo recibir informes.';
		case 'sp':
			return `Política para los subdominios: ${v}.`;
		case 'np':
			return `Política para subdominios que no existen: ${v}.`;
		case 'pct':
			return `La política se aplica al ${value} % de los correos que fallan.`;
		case 'adkim':
			return v === 's' ? 'Alineación DKIM estricta: el dominio firmante tiene que coincidir exactamente.' : 'Alineación DKIM relajada: basta con el mismo dominio principal.';
		case 'aspf':
			return v === 's' ? 'Alineación SPF estricta: el dominio del sobre tiene que coincidir exactamente.' : 'Alineación SPF relajada: basta con el mismo dominio principal.';
		case 'rua':
			return 'Dónde se envían los informes diarios agregados.';
		case 'ruf':
			return 'Dónde se envían los informes de fallos uno a uno (pocos proveedores los mandan).';
		case 'fo':
			return 'Cuándo se generan los informes de fallos.';
		case 'ri':
			return `Cada cuánto se piden los informes agregados (${value} s).`;
		case 'rf':
			return 'Formato de los informes de fallos.';
		default:
			return 'Etiqueta no estándar: se ignora.';
	}
}

const mailtoList = (value: string | undefined) =>
	(value ?? '')
		.split(',')
		.map((s) => s.trim())
		.filter(Boolean);

/** Nombres donde se busca DMARC: el propio y los superiores hasta dos etiquetas. */
export function dmarcCandidates(domain: string): string[] {
	const labels = domain.toLowerCase().replace(/\.$/, '').split('.');
	const out: string[] = [];
	for (let i = 0; i <= labels.length - 2 && out.length < 8; i++) out.push(labels.slice(i).join('.'));
	return out.length ? out : [domain];
}

export async function analyzeDmarc(query: QueryFn, domain: string): Promise<DmarcAnalysis> {
	const base: DmarcAnalysis = {
		domain,
		foundAt: null,
		inherited: false,
		records: [],
		record: null,
		policy: null,
		subdomainPolicy: null,
		pct: 100,
		adkim: 'r',
		aspf: 'r',
		rua: [],
		ruf: [],
		findings: [],
		unavailable: false,
	};
	let records: string[] = [];
	let foundDomain: string | null = null;
	for (const candidate of dmarcCandidates(domain)) {
		const txt = await lookupTxt(query, `_dmarc.${candidate}`);
		if (isLookupError(txt.status)) {
			return { ...base, unavailable: txt.status === 'error', findings: [finding('error', 'DMARC', `No se ha podido consultar DMARC: ${txt.message}`)] };
		}
		records = txt.texts.filter(isDmarcRecord);
		if (records.length) {
			foundDomain = candidate;
			break;
		}
	}
	if (!foundDomain) {
		return {
			...base,
			findings: [finding('error', 'DMARC', 'No hay DMARC: nadie les dice a los servidores qué hacer con los correos que suplantan tu dominio.')],
		};
	}
	const findings: Finding[] = [];
	const inherited = foundDomain !== domain.toLowerCase();
	if (inherited) findings.push(finding('info', 'DMARC', `${domain} no tiene DMARC propio: se aplica el de ${foundDomain}.`));
	if (records.length > 1) {
		findings.push(finding('error', 'DMARC', `Hay ${records.length} registros DMARC. Con más de uno, los servidores los ignoran todos.`));
	}
	const record = parseDmarc(records[0]);
	for (const e of record.errors) findings.push(finding('error', 'DMARC', e));
	const t = record.tags;
	const policy = POLICIES.has((t.p ?? '').toLowerCase()) ? ((t.p.toLowerCase()) as DmarcPolicy) : null;
	const spRaw = (t.sp ?? '').toLowerCase();
	const subdomainPolicy = POLICIES.has(spRaw) ? (spRaw as DmarcPolicy) : policy;
	const pct = /^\d+$/.test(t.pct ?? '') ? Math.min(100, Number(t.pct)) : 100;
	const rua = mailtoList(t.rua);
	const ruf = mailtoList(t.ruf);
	// Si el DMARC es heredado, lo que cuenta es la política de subdominios.
	const effective = inherited ? subdomainPolicy : policy;

	if (effective === 'none') {
		findings.push(finding('warn', 'DMARC', 'Tu política es none: no protege de la suplantación. Sirve para empezar y recibir informes; cuando los revises, sube a quarantine y luego a reject.'));
	} else if (effective === 'quarantine') {
		findings.push(finding('ok', 'DMARC', 'Política quarantine: los correos que suplantan tu dominio van a spam. El siguiente paso es reject.'));
	} else if (effective === 'reject') {
		findings.push(finding('ok', 'DMARC', 'Política reject: los correos que suplantan tu dominio se rechazan. Es la máxima protección.'));
	}
	if (!inherited && policy && policy !== 'none' && subdomainPolicy === 'none') {
		findings.push(finding('warn', 'DMARC', 'sp=none: tus subdominios quedan sin protección y se pueden usar para suplantarte.'));
	}
	if (pct < 100 && effective !== 'none') {
		findings.push(finding('warn', 'DMARC', `pct=${pct}: la política solo se aplica al ${pct} % de los correos que fallan. Súbelo a 100 cuando puedas.`));
	}
	if (rua.length === 0) {
		findings.push(finding('warn', 'DMARC', 'No hay rua: no recibirás informes y no sabrás quién envía correo en tu nombre.'));
	} else if (rua.some((u) => !/^mailto:/i.test(u))) {
		findings.push(finding('warn', 'DMARC', 'Alguna dirección de rua no empieza por mailto:.'));
	}
	if ((t.adkim ?? '').toLowerCase() === 's' || (t.aspf ?? '').toLowerCase() === 's') {
		findings.push(finding('info', 'DMARC', 'Usas alineación estricta: comprueba que tus proveedores envían con tu dominio exacto, no con un subdominio.'));
	}
	return {
		domain,
		foundAt: `_dmarc.${foundDomain}`,
		inherited,
		records,
		record,
		policy,
		subdomainPolicy,
		pct,
		adkim: (t.adkim ?? 'r').toLowerCase() === 's' ? 's' : 'r',
		aspf: (t.aspf ?? 'r').toLowerCase() === 's' ? 's' : 'r',
		rua,
		ruf,
		findings,
		unavailable: false,
	};
}
