/**
 * Informe del análisis en Markdown. Se genera en el navegador y no sale de él
 * salvo que el usuario lo copie o lo descargue.
 * Los valores del DNS van siempre en código (`…`): un TXT con HTML o Markdown no se interpreta.
 */
import type { Resolver } from '../data/resolvers';
import { requirementText, type ProviderReport } from './providers-check';
import type { CompareResult } from './compare';
import type { ParsedInput } from './domain';
import type { Severity } from './findings';
import type { MailReport } from './mail-check';
import { formatTtl, type RecordsReport } from './records';
import { SPF_LOOKUP_LIMIT } from './spf';

export interface AnalysisState {
	input: ParsedInput | null;
	resolver: Resolver | null;
	records: RecordsReport | null;
	mail: MailReport | null;
	providers: ProviderReport[] | null;
	compare: CompareResult | null;
}

const SEVERITY_TEXT: Record<Severity, string> = { ok: 'OK', error: 'ERROR', warn: 'AVISO', info: 'INFO', missing: 'NO ENCONTRADO' };

/** Valor en código Markdown, a prueba de comillas invertidas y saltos de línea. */
export function code(value: string): string {
	const clean = value.replace(/[\r\n]+/g, ' ');
	const longest = Math.max(0, ...(clean.match(/`+/g) ?? []).map((m) => m.length));
	const fence = '`'.repeat(longest + 1);
	const pad = clean.startsWith('`') || clean.endsWith('`') ? ' ' : '';
	return `${fence}${pad}${clean}${pad}${fence}`;
}

/** Texto libre (mensajes propios) sin caracteres que cambien el formato. */
const text = (value: string) => value.replace(/[\r\n]+/g, ' ');

function formatDate(d: Date): string {
	const pad = (n: number) => String(n).padStart(2, '0');
	return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function recordsSection(r: RecordsReport): string[] {
	const out = ['## Registros', ''];
	out.push(`- DNSSEC: ${r.dnssec === 'validated' ? 'validado' : r.dnssec === 'not-validated' ? 'sin validar' : 'desconocido'}`);
	if (r.cnameChain.length) out.push(`- Cadena CNAME: ${[r.cnameChain[0].from, ...r.cnameChain.map((l) => l.to)].map(code).join(' → ')}`);
	out.push('');
	for (const t of r.results) {
		out.push(`### ${t.type}`, '');
		if (t.status !== 'ok') {
			out.push(`${t.rcode ? `${t.rcode}: ` : ''}${text(t.message)}`, '');
			continue;
		}
		for (const row of t.rows) {
			const prio = row.priority !== null ? `prioridad ${row.priority} · ` : '';
			out.push(`- ${code(row.name)} · ${prio}TTL ${row.ttl} s (${formatTtl(row.ttl)}) · ${code(row.value)}`);
		}
		out.push('');
	}
	return out;
}

function mailSection(m: MailReport): string[] {
	const out = ['## Correo', '', `**${text(m.score.headline)}** (${m.score.errors} errores, ${m.score.warnings} avisos)`, ''];
	for (const f of m.findings) out.push(`- **${SEVERITY_TEXT[f.severity]}** · ${f.area}: ${text(f.message)}`);
	out.push('', '### MX', '');
	if (m.mx.hosts.length) for (const h of m.mx.hosts) out.push(`- ${h.priority} ${code(h.host)}${h.ips.length ? ` → ${h.ips.map(code).join(', ')}` : ''}`);
	else out.push(m.mx.nullMx ? 'MX nulo: no recibe correo.' : 'Sin MX.');
	out.push('', '### SPF', '');
	if (m.spf.tree?.record) {
		out.push(code(m.spf.tree.record), '', `Consultas DNS: ${m.spf.totalLookups} de ${SPF_LOOKUP_LIMIT}.`);
	} else out.push('Sin registro SPF.');
	out.push('', '### DMARC', '');
	if (m.dmarc.records[0]) out.push(`${code(m.dmarc.foundAt ?? '')}: ${code(m.dmarc.records[0])}`);
	else out.push('Sin registro DMARC.');
	out.push('', '### DKIM', '');
	for (const d of m.dkim) out.push(`- ${code(d.selector)}: ${SEVERITY_TEXT[d.severity]} · ${text(d.message)}`);
	if (!m.dkim.length) out.push('No se ha probado ningún selector.');
	out.push('', '### Otros', '');
	for (const e of m.extras) out.push(`- ${e.label} (${code(e.name)}): ${SEVERITY_TEXT[e.severity]}${e.record ? ` · ${code(e.record)}` : ''}`);
	out.push('');
	return out;
}

function providersSection(reports: ProviderReport[]): string[] {
	const out = ['## Microsoft 365 y Google Workspace', ''];
	for (const r of reports) {
		out.push(`### ${r.provider.name}${r.inUse ? ' (en uso)' : ' (no detectado)'}`, '');
		for (const c of r.checks) {
			const found = c.found.length ? c.found.map(code).join(', ') : '—';
			out.push(`- **${SEVERITY_TEXT[c.severity]}** · ${c.record.label} (${requirementText(c.record.requirement).toLowerCase()}) · ${code(c.name)}: ${text(c.message)} Encontrado: ${found}`);
		}
		out.push('', `Valores revisados el ${r.provider.reviewed.split('-').reverse().join('/')}.`, '');
	}
	return out;
}

function compareSection(c: CompareResult): string[] {
	const out = ['## Comparación de resolutores', '', `${code(c.name)} ${c.type}: ${text(c.message)}`, ''];
	for (const a of c.answers) {
		if (!a.ok) out.push(`- ${a.resolver.name}: sin respuesta (${text(a.error ?? '')})`);
		else out.push(`- ${a.resolver.name}: ${a.rcode} · TTL ${a.ttl ?? '—'} s · ${a.values.length ? a.values.map(code).join(', ') : 'sin datos'}`);
	}
	out.push('', 'La propagación depende del TTL. Hasta que caduque, algunos resolutores pueden dar el valor antiguo.', '');
	return out;
}

export function buildReport(state: AnalysisState, now: Date): string {
	if (!state.input) return '';
	const input = state.input;
	const title = input.kind === 'ip' ? input.ip : input.ascii;
	const out = [`# Informe DNS · ${title}`, ''];
	if (input.kind === 'domain' && input.unicode !== input.ascii) out.push(`- Nombre internacional: ${code(input.unicode)}`);
	if (input.kind === 'ip') out.push(`- Consulta inversa: ${code(input.ptrName)}`);
	out.push(`- Fecha: ${formatDate(now)}`);
	if (state.resolver) out.push(`- Resolutor: ${state.resolver.name} (DNS sobre HTTPS)`);
	out.push('');
	if (state.records) out.push(...recordsSection(state.records));
	if (state.mail) out.push(...mailSection(state.mail));
	if (state.providers) out.push(...providersSection(state.providers));
	if (state.compare) out.push(...compareSection(state.compare));
	out.push('---', '', 'Generado en dns.rohdev.es. Las consultas se hicieron desde el navegador al resolutor indicado.', '');
	return out.join('\n');
}
