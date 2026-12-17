/**
 * Comprobaciones guiadas de Microsoft 365 y Google Workspace: lo esperado frente a lo encontrado.
 * Si el dominio no usa un proveedor (según su MX), lo que falta se muestra como «no encontrado», sin errores.
 */
import { PROVIDERS, type ExpectedRecord, type Provider, type Requirement } from '../data/providers';
import { checkDkim } from './dkim';
import type { Severity } from './findings';
import { answersOfType } from './doh';
import { formatValue, isLookupError, lookupTxt, stripDot, type QueryFn } from './records';
import { analyzeSpf, isSpfRecord, spfIncludes } from './spf';

export interface ProviderCheck {
	record: ExpectedRecord;
	/** Nombre consultado. */
	name: string;
	found: string[];
	severity: Severity;
	message: string;
}

export interface ProviderReport {
	provider: Provider;
	inUse: boolean;
	checks: ProviderCheck[];
	ok: number;
	problems: number;
}

const fqdn = (prefix: string, domain: string) => (prefix ? `${prefix}.${domain}` : domain);

function missingSeverity(req: Requirement, inUse: boolean): Severity {
	if (!inUse) return 'missing';
	if (req === 'required') return 'error';
	if (req === 'recommended') return 'warn';
	return 'missing';
}

const REQUIREMENT_TEXT: Record<Requirement, string> = {
	required: 'Obligatorio',
	recommended: 'Recomendado',
	optional: 'Opcional',
	info: 'Informativo',
};
export const requirementText = (r: Requirement) => REQUIREMENT_TEXT[r];

/** Valores encontrados para un registro esperado (o null si la consulta falló). */
async function lookup(query: QueryFn, domain: string, rec: ExpectedRecord): Promise<{ found: string[]; failed: boolean }> {
	const name = fqdn(rec.prefix, domain);
	if (rec.kind === 'txt' || rec.kind === 'spf-include') {
		const t = await lookupTxt(query, name);
		if (isLookupError(t.status)) return { found: [], failed: true };
		return { found: rec.kind === 'spf-include' ? t.texts.filter(isSpfRecord) : t.texts, failed: false };
	}
	const q = await query(name, rec.type);
	if (!q.ok || q.response.status === 2) return { found: [], failed: true };
	const values = answersOfType(q.response, rec.type).map((a) => formatValue(rec.type, a.data));
	if (rec.kind === 'mx') return { found: values.map((v) => `${v.priority ?? ''} ${stripDot(v.value)}`.trim().toLowerCase()), failed: false };
	return { found: values.map((v) => stripDot(v.value).toLowerCase()), failed: false };
}

async function check(query: QueryFn, domain: string, rec: ExpectedRecord, inUse: boolean): Promise<ProviderCheck> {
	const name = fqdn(rec.prefix, domain);
	if (rec.kind === 'dkim-txt') {
		const d = await checkDkim(query, domain, rec.prefix.replace(/\._domainkey$/, ''));
		const found = d.record ? [d.record] : [];
		if (d.status === 'error') return { record: rec, name, found, severity: 'warn', message: 'No se ha podido consultar.' };
		if (d.status === 'missing') return { record: rec, name, found, severity: missingSeverity(rec.requirement, inUse), message: 'No hay clave DKIM en este selector.' };
		return { record: rec, name, found, severity: d.severity === 'missing' ? 'warn' : d.severity, message: d.message };
	}
	const { found, failed } = await lookup(query, domain, rec);
	const base = { record: rec, name, found };
	if (failed) return { ...base, severity: 'warn', message: 'No se ha podido consultar.' };

	if (rec.kind === 'spf-include') {
		if (!found.length) return { ...base, severity: missingSeverity(rec.requirement, inUse), message: 'No hay registro SPF.' };
		const spf = await analyzeSpf(query, domain);
		if (spfIncludes(spf.tree, rec.include!)) return { ...base, severity: 'ok', message: `El SPF incluye ${rec.include}.` };
		return { ...base, severity: inUse ? 'error' : 'missing', message: `El SPF no incluye ${rec.include}.` };
	}

	if (!found.length) {
		const message = rec.requirement === 'info' ? 'No existe.' : inUse ? 'Falta este registro.' : 'No existe.';
		return { ...base, severity: rec.requirement === 'info' ? 'info' : missingSeverity(rec.requirement, inUse), message };
	}
	if (!rec.match) return { ...base, severity: 'info', message: 'Existe.' };

	const value = (v: string) => (rec.kind === 'mx' ? v.split(' ').pop() ?? v : v);
	if (rec.kind === 'txt') {
		const hits = found.filter((v) => rec.match!.test(v));
		return hits.length
			? { record: rec, name, found: hits, severity: rec.requirement === 'info' ? 'info' : 'ok', message: 'Existe.' }
			: { ...base, found: [], severity: rec.requirement === 'info' ? 'info' : missingSeverity(rec.requirement, inUse), message: 'No existe.' };
	}
	if (found.some((v) => rec.match!.test(value(v)))) {
		const others = rec.kind === 'mx' ? found.filter((v) => !rec.match!.test(value(v))) : [];
		return others.length
			? { ...base, severity: 'warn', message: `Hay también otros MX (${others.map(value).join(', ')}): parte del correo podría no llegar a este proveedor.` }
			: { ...base, severity: 'ok', message: 'Coincide con lo esperado.' };
	}
	if (rec.acceptable && found.some((v) => rec.acceptable!.match.test(value(v)))) return { ...base, severity: 'warn', message: rec.acceptable.note };
	if (!inUse) return { ...base, severity: 'missing', message: 'Existe, pero apunta a otro proveedor.' };
	return { ...base, severity: rec.requirement === 'required' ? 'error' : 'warn', message: 'Existe, pero no apunta a donde debería.' };
}

export async function runProviderChecks(query: QueryFn, domain: string, mxHosts?: string[]): Promise<ProviderReport[]> {
	let hosts = mxHosts;
	if (!hosts) {
		const q = await query(domain, 'MX');
		hosts = q.ok ? answersOfType(q.response, 'MX').map((a) => stripDot(formatValue('MX', a.data).value).toLowerCase()) : [];
	}
	return Promise.all(
		PROVIDERS.map(async (provider) => {
			const inUse = hosts!.some((h) => provider.detect.test(h));
			const checks = await Promise.all(provider.records.map((rec) => check(query, domain, rec, inUse)));
			return {
				provider,
				inUse,
				checks,
				ok: checks.filter((c) => c.severity === 'ok').length,
				problems: checks.filter((c) => c.severity === 'error' || c.severity === 'warn').length,
			};
		}),
	);
}
