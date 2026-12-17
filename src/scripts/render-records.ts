/** Pinta la pestaña Registros. Todo con textContent; los valores nunca son enlaces. */
import type { ParsedInput } from '../lib/domain';
import { formatTtl, type RecordsReport, type TypeResult } from '../lib/records';
import { byId } from './dom';
import { copyButton, dataTable, h, replace, statusTag, type StatusTone } from './render';

function statusFor(t: TypeResult): { label: string; tone: StatusTone } {
	switch (t.status) {
		case 'ok':
			return { label: `${t.rows.length} ${t.rows.length === 1 ? 'registro' : 'registros'}`, tone: 'pass' };
		case 'empty':
			return { label: 'No encontrado', tone: 'muted' };
		case 'nxdomain':
			return { label: 'NXDOMAIN', tone: 'muted' };
		case 'servfail':
			return { label: 'SERVFAIL', tone: 'fail' };
		case 'dns-error':
			return { label: t.rcode ?? 'Error', tone: 'fail' };
		case 'error':
			return { label: 'Error', tone: 'fail' };
	}
}

/**
 * Sin CNAME: los alias suelen estar en los subdominios (www., ip.…), y el DNS no permite
 * listar los subdominios de un dominio. Un dominio raíz, además, no puede tener CNAME.
 */
function cnameHint(name: string): HTMLParagraphElement {
	const example = `www.${name}`;
	return h(
		'p',
		'mt-2 text-sm text-white/60',
		'Cada CNAME vive en un nombre concreto, normalmente un subdominio como ',
		h('span', 'font-mono text-white/80', example),
		'. El DNS no permite listar los subdominios de un dominio: consúltalos uno a uno. Un dominio raíz no puede tener CNAME (algunos proveedores lo simulan con «CNAME flattening» y lo publican como A y AAAA).',
	);
}

function typeSection(t: TypeResult, name: string): HTMLElement {
	const { label, tone } = statusFor(t);
	const section = h('section', 'rounded-2xl border border-white/10 bg-white/5 p-6');
	section.setAttribute('aria-label', `Registros ${t.type}`);
	section.append(
		h(
			'div',
			'flex flex-wrap items-center justify-between gap-3',
			h('h3', 'font-mono text-lg font-medium tracking-[0.06em]', t.type),
			h('div', 'flex flex-wrap items-center gap-2', statusTag(label, tone), t.rcode ? h('span', 'chip', t.rcode) : null, h('span', 'chip', `${t.ms} ms`)),
		),
	);
	if (t.status !== 'ok') {
		section.append(h('p', 'mt-3 text-white/80', t.message));
		if (t.comment && (t.status === 'servfail' || t.status === 'dns-error')) section.append(h('p', 'mt-2 break-words font-mono text-xs text-white/60', `Resolutor: ${t.comment}`));
		if (t.type === 'CNAME' && t.status === 'empty') section.append(cnameHint(name));
		return section;
	}
	const withPriority = t.type === 'MX' || t.type === 'SRV';
	const columns = [
		{ label: 'Nombre', rowHeader: true },
		...(withPriority ? [{ label: 'Prioridad' }] : []),
		{ label: 'TTL' },
		{ label: 'Valor', wrap: true },
		{ label: '' },
	];
	const rows = t.rows.map((r) => {
		const value = h('div', null, h('span', null, r.value), r.note ? h('span', 'mt-1 block font-sans text-xs text-white/60', r.note) : null);
		const ttl = h('span', null, `${r.ttl} s`, h('span', 'block text-xs text-white/60', formatTtl(r.ttl)));
		return [
			h('span', 'font-mono', r.name),
			...(withPriority ? [String(r.priority ?? '—')] : []),
			ttl,
			value,
			copyButton(r.value, `Copiar el valor ${t.type} de ${r.name}`),
		];
	});
	section.append(dataTable(`${t.type} · ${t.rows.length} ${t.rows.length === 1 ? 'registro' : 'registros'}`, columns, rows));
	return section;
}

export function renderRecords(input: ParsedInput, report: RecordsReport): void {
	const name = byId('records-name');
	if (name) name.textContent = input.kind === 'ip' ? `${input.ip} → ${input.ptrName}` : input.ascii;
	const unicode = byId('records-unicode');
	if (unicode) {
		const show = input.kind === 'domain' && input.unicode !== input.ascii;
		unicode.hidden = !show;
		unicode.textContent = show && input.kind === 'domain' ? `Se ve como: ${input.unicode}` : '';
	}

	const dnssec = byId('records-dnssec');
	if (report.dnssec === 'validated') replace(dnssec, statusTag('DNSSEC · Validado', 'pass'));
	else if (report.dnssec === 'not-validated') replace(dnssec, statusTag('DNSSEC · Sin validar', 'muted'));
	else replace(dnssec);

	const chain = byId('records-chain');
	if (chain) {
		chain.hidden = report.cnameChain.length === 0;
		if (report.cnameChain.length) {
			const row = h('div', 'chain', h('span', 'chain-node', report.cnameChain[0].from));
			for (const link of report.cnameChain) row.append(h('span', 'chain-arrow', `→ CNAME · ${formatTtl(link.ttl)} →`), h('span', 'chain-node', link.to));
			replace(chain, h('p', 'font-mono text-xs uppercase tracking-[0.08em] text-white/60', 'Cadena CNAME hasta el destino final'), h('div', 'mt-2', row));
		}
	}

	const order = (t: TypeResult) => (t.status === 'ok' ? 0 : t.status === 'error' || t.status === 'servfail' ? 1 : 2);
	const sorted = [...report.results].sort((a, b) => order(a) - order(b));
	replace(byId('records-tables'), ...sorted.map((t) => typeSection(t, report.name)));
}

export function clearRecords(): void {
	replace(byId('records-tables'));
	replace(byId('records-dnssec'));
	const chain = byId('records-chain');
	if (chain) chain.hidden = true;
	const name = byId('records-name');
	if (name) name.textContent = '—';
	const unicode = byId('records-unicode');
	if (unicode) unicode.hidden = true;
}
