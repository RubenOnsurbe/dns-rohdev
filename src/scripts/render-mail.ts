/** Pinta la pestaña Correo. Todo con textContent: los registros los escribe cualquiera. */
import { explainTag } from '../lib/dmarc';
import type { DkimResult } from '../lib/dkim';
import type { Finding, Severity } from '../lib/findings';
import type { MailReport } from '../lib/mail-check';
import { SPF_LOOKUP_LIMIT, type SpfNode } from '../lib/spf';
import { byId } from './dom';
import { copyButton, dataTable, h, replace, SEVERITY_TAG, severityTag, statusTag } from './render';

const QUALIFIER_LABEL = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' } as const;

/** Peor gravedad de una lista (para la etiqueta de cada bloque). */
function worst(findings: Finding[], fallback: Severity = 'ok'): Severity {
	for (const s of ['error', 'warn', 'missing', 'info', 'ok'] as Severity[]) if (findings.some((f) => f.severity === s)) return s;
	return fallback;
}

function findingList(findings: Finding[], showArea = false): HTMLUListElement {
	const ul = h('ul', 'mt-4 space-y-2');
	for (const f of findings) {
		ul.append(h('li', 'flex flex-wrap items-start gap-x-3 gap-y-1 text-sm text-white/80', severityTag(f.severity), showArea ? h('span', 'chip shrink-0', f.area) : null, h('span', 'min-w-0 basis-full sm:basis-0 sm:flex-1', f.message)));
	}
	return ul;
}

function recordBlock(label: string, value: string): HTMLDivElement {
	return h(
		'div',
		'mt-4',
		h('div', 'flex flex-wrap items-center justify-between gap-2', h('p', 'font-mono text-xs uppercase tracking-[0.08em] text-white/60', label), copyButton(value, `Copiar ${label.toLowerCase()}`)),
		h('pre', 'raw-block mt-2', value),
	);
}

// ---------- Resumen ----------

function renderSummary(r: MailReport): void {
	const domain = byId('mail-domain');
	if (domain) domain.textContent = r.domain;
	replace(byId('mail-score-tag'), statusTag(r.score.label, SEVERITY_TAG[r.score.severity].tone));
	const headline = byId('mail-headline');
	if (headline) headline.textContent = r.score.headline;
	const counts = byId('mail-counts');
	if (counts) counts.textContent = `${r.score.errors} ${r.score.errors === 1 ? 'error' : 'errores'} · ${r.score.warnings} ${r.score.warnings === 1 ? 'aviso' : 'avisos'}`;
	const list = byId('mail-findings');
	if (list) {
		const items = findingList(r.findings, true);
		replace(list, ...Array.from(items.children));
	}
}

// ---------- MX ----------

function renderMx(r: MailReport): void {
	replace(byId('mx-tag'), severityTag(worst(r.mx.findings)));
	const body = byId('mx-body');
	if (!r.mx.hosts.length) {
		replace(body, findingList(r.mx.findings));
		return;
	}
	const rows = r.mx.hosts.map((m) => {
		let status: HTMLElement;
		if (m.isIp) status = severityTag('error');
		else if (m.resolves === false) status = statusTag('No resuelve', 'fail');
		else if (m.resolves === null) status = severityTag('warn');
		else status = m.cname ? statusTag('Alias', 'warn') : severityTag('ok');
		return [h('span', 'font-mono', m.host), String(m.priority), m.ips.length ? m.ips.join(', ') : '—', status];
	});
	replace(
		body,
		dataTable('Servidores de correo, por prioridad', [{ label: 'Servidor', rowHeader: true }, { label: 'Prioridad' }, { label: 'IPs', wrap: true }, { label: 'Estado' }], rows),
		findingList(r.mx.findings.filter((f) => f.severity !== 'ok')),
	);
}

// ---------- SPF ----------

function termsTable(node: SpfNode): HTMLDivElement {
	const rows = node.terms.map((t) => [
		h('span', 'font-mono', t.raw),
		t.kind === 'modifier' || t.kind === 'unknown' ? '—' : `${t.qualifier} ${QUALIFIER_LABEL[t.qualifier]}`,
		t.lookups ? String(t.lookups) : '0',
		h('span', 'font-sans text-white/80', t.problem ? `${t.explanation} ${t.problem}` : t.explanation),
	]);
	return dataTable(`Mecanismos de ${node.domain}`, [{ label: 'Término', rowHeader: true }, { label: 'Resultado' }, { label: 'Consultas' }, { label: 'Qué hace', wrap: true }], rows);
}

/** Suma las consultas de un nodo y sus hijos. */
const subtreeLookups = (n: SpfNode): number => n.lookups + n.children.reduce((s, c) => s + subtreeLookups(c), 0);

function treeNode(node: SpfNode): HTMLElement {
	const label = `${node.via ?? 'spf'} ${node.domain}`;
	if (node.skipped || node.error || !node.record) {
		return h(
			'div',
			'text-sm',
			h('span', 'font-mono text-white', label),
			' ',
			node.error ? severityTag('error') : statusTag('No seguido', 'muted'),
			h('span', 'ml-2 text-white/60', node.error ?? node.skipped ?? 'Sin registro SPF.'),
		);
	}
	const details = h('details', 'group');
	details.append(
		h(
			'summary',
			'flex cursor-pointer list-none flex-wrap items-center gap-2 text-sm hover:text-cyan-400',
			h('span', 'font-mono text-cyan-400 transition group-open:rotate-45', '+'),
			h('span', 'font-mono text-white', label),
			h('span', 'chip', `${subtreeLookups(node)} ${subtreeLookups(node) === 1 ? 'consulta' : 'consultas'}`),
		),
		h('pre', 'raw-block mt-2', node.record),
		termsTable(node),
	);
	if (node.children.length) details.append(h('div', 'spf-tree', ...node.children.map(treeNode)));
	return details;
}

function renderSpf(r: MailReport): void {
	const spf = r.spf;
	replace(byId('spf-tag'), severityTag(worst(spf.findings)));
	const lookups = byId('spf-lookups');
	const body = byId('spf-body');
	if (!spf.tree || !spf.tree.record) {
		if (lookups) lookups.hidden = true;
		replace(body, findingList(spf.findings));
		return;
	}
	if (lookups) lookups.hidden = false;
	const count = byId('spf-lookups-count');
	if (count) count.textContent = `${spf.totalLookups} / ${SPF_LOOKUP_LIMIT}`;
	const bar = byId('spf-lookups-bar');
	if (bar) {
		// CSSOM (no atributo style): permitido por la CSP.
		bar.style.width = `${Math.min(100, (spf.totalLookups / SPF_LOOKUP_LIMIT) * 100)}%`;
		bar.classList.toggle('is-over', spf.totalLookups > SPF_LOOKUP_LIMIT);
		bar.classList.toggle('is-near', spf.totalLookups >= SPF_LOOKUP_LIMIT - 1 && spf.totalLookups <= SPF_LOOKUP_LIMIT);
	}
	const extra = spf.records.slice(1).map((rec, i) => recordBlock(`Registro SPF ${i + 2} (sobra)`, rec));
	const nested = spf.tree.children.length
		? h('div', 'mt-6', h('p', 'font-mono text-xs uppercase tracking-[0.08em] text-white/60', 'Include y redirect, siguiendo cada uno'), h('div', 'spf-tree', ...spf.tree.children.map(treeNode)))
		: null;
	replace(body, recordBlock('Registro SPF', spf.tree.record), ...extra, termsTable(spf.tree), nested, findingList(spf.findings));
}

// ---------- DMARC ----------

function renderDmarc(r: MailReport): void {
	const d = r.dmarc;
	replace(byId('dmarc-tag'), severityTag(worst(d.findings)));
	const body = byId('dmarc-body');
	if (!d.record) {
		replace(body, findingList(d.findings));
		return;
	}
	const rows = d.record.order.map((key) => [h('span', 'font-mono', key), d.record!.tags[key], h('span', 'font-sans text-white/80', explainTag(key, d.record!.tags[key]))]);
	replace(
		body,
		h('p', 'mt-4 font-mono text-sm text-white/60', `Encontrado en ${d.foundAt}${d.inherited ? ' (heredado)' : ''}`),
		recordBlock('Registro DMARC', d.records[0]),
		dataTable('Etiquetas DMARC', [{ label: 'Etiqueta', rowHeader: true }, { label: 'Valor', wrap: true }, { label: 'Qué significa', wrap: true }], rows),
		findingList(d.findings),
	);
}

// ---------- DKIM ----------

function dkimStatusTag(d: DkimResult): HTMLSpanElement {
	if (d.status === 'revoked') return statusTag('Revocada', 'warn');
	if (d.status === 'no-key') return statusTag('Sin clave', 'warn');
	return severityTag(d.severity);
}

export function renderDkim(results: DkimResult[], findings: Finding[]): void {
	const dkimFindings = findings.filter((f) => f.area === 'DKIM');
	replace(byId('dkim-tag'), severityTag(worst(dkimFindings, 'missing')));
	if (!results.length) {
		replace(byId('dkim-body'), h('p', 'mt-4 text-white/60', 'Elige al menos un selector.'));
		return;
	}
	const rows = results.map((d) => [
		h('span', 'font-mono', d.selector),
		dkimStatusTag(d),
		d.keyType ? d.keyType.toUpperCase() : '—',
		d.bits ? `${d.bits} bits` : '—',
		h('span', 'font-sans text-white/80', d.message, d.cname && d.status !== 'no-key' ? h('span', 'mt-1 block font-mono text-xs text-white/60', `CNAME → ${d.cname}`) : null),
	]);
	const keys = results.filter((d) => d.record).map((d) => recordBlock(`Registro ${d.name}`, d.record!));
	replace(
		byId('dkim-body'),
		dataTable('Selectores DKIM probados', [{ label: 'Selector', rowHeader: true }, { label: 'Estado' }, { label: 'Tipo' }, { label: 'Longitud' }, { label: 'Detalle', wrap: true }], rows),
		...keys,
	);
}

// ---------- Otros ----------

function renderExtras(r: MailReport): void {
	const rows = r.extras.map((e) => [h('span', 'font-mono', e.label), severityTag(e.severity), h('span', 'font-mono text-white/80', e.name), h('span', 'font-sans text-white/80', e.message)]);
	replace(byId('extras-body'), dataTable('MTA-STS, TLS-RPT y BIMI', [{ label: 'Registro', rowHeader: true }, { label: 'Estado' }, { label: 'Nombre' }, { label: 'Qué es', wrap: true }], rows));
}

export function renderMail(r: MailReport): void {
	const notDomain = byId('mail-not-domain');
	if (notDomain) notDomain.hidden = true;
	const content = byId('mail-content');
	if (content) content.hidden = false;
	renderSummary(r);
	renderMx(r);
	renderSpf(r);
	renderDmarc(r);
	renderDkim(r.dkim, r.findings);
	renderExtras(r);
}

export function showMailNotDomain(): void {
	const notDomain = byId('mail-not-domain');
	if (notDomain) notDomain.hidden = false;
	const content = byId('mail-content');
	if (content) content.hidden = true;
}
