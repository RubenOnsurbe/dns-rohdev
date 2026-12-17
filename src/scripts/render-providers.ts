/** Pinta la pestaña Microsoft 365 / Google. Los valores del DNS van como texto, nunca como enlaces. */
import { requirementText, type ProviderReport } from '../lib/providers-check';
import { byId } from './dom';
import { dataTable, h, replace, severityTag, statusTag } from './render';

const formatDate = (iso: string) => iso.split('-').reverse().join('/');

function providerCard(report: ProviderReport): HTMLElement {
	const { provider } = report;
	const card = h('section', 'rounded-2xl border border-white/10 bg-white/5 p-6');
	card.setAttribute('aria-label', provider.name);
	const tag = report.inUse
		? report.problems
			? statusTag(`${report.problems} por revisar`, 'warn')
			: statusTag('Bien configurado', 'pass')
		: statusTag('No detectado', 'muted');
	card.append(
		h('div', 'flex flex-wrap items-center justify-between gap-3', h('h3', 'text-lg font-bold', provider.name), tag),
		h('p', 'mt-2 text-sm text-white/60', `Valores revisados en la documentación oficial el ${formatDate(provider.reviewed)}.`),
	);
	const rows = report.checks.map((c) => {
		const docs = h('a', 'mt-1 inline-block font-sans text-xs text-cyan-400 hover:underline', 'Documentación oficial');
		docs.href = c.record.docsUrl;
		docs.target = '_blank';
		docs.rel = 'noopener noreferrer';
		return [
			h(
				'span',
				'font-sans font-medium',
				c.record.label,
				h('span', 'block font-mono text-xs font-normal text-white/60', `${c.record.type} · ${requirementText(c.record.requirement)}`),
				h('span', 'mt-1 block font-mono text-xs font-normal text-white/80', c.name),
			),
			h('span', null, severityTag(c.severity), h('span', 'mt-1 block font-sans text-xs text-white/80', c.message)),
			h('span', 'font-sans text-white/80', c.record.expected, h('span', 'mt-1 block text-xs text-white/60', c.record.why), docs),
			c.found.length ? h('span', 'font-mono text-xs', c.found.join('\n')) : h('span', 'text-white/60', '—'),
		];
	});
	card.append(
		dataTable(
			`${provider.name}: esperado frente a encontrado`,
			[{ label: 'Registro', rowHeader: true, wrap: true }, { label: 'Estado', wrap: true }, { label: 'Esperado', wrap: true }, { label: 'Encontrado', wrap: true }],
			rows,
		),
	);
	return card;
}

export function renderProviders(reports: ProviderReport[]): void {
	const notDomain = byId('providers-not-domain');
	if (notDomain) notDomain.hidden = true;
	const content = byId('providers-content');
	if (content) content.hidden = false;
	const inUse = reports.filter((r) => r.inUse);
	const headline = byId('providers-headline');
	if (headline) {
		headline.textContent = inUse.length
			? `Usas ${inUse.map((r) => r.provider.name).join(' y ')}.`
			: 'No parece que el correo esté en Microsoft 365 ni en Google Workspace.';
	}
	// Primero el proveedor en uso.
	const sorted = [...reports].sort((a, b) => Number(b.inUse) - Number(a.inUse));
	replace(byId('providers-body'), ...sorted.map(providerCard));
}

export function showProvidersNotDomain(): void {
	const notDomain = byId('providers-not-domain');
	if (notDomain) notDomain.hidden = false;
	const content = byId('providers-content');
	if (content) content.hidden = true;
}
