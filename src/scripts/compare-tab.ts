/**
 * Pestaña Comparar: la misma consulta en todos los resolutores a la vez.
 * Pasa por las mismas comprobaciones de nombres internos que el buscador.
 */
import { RESOLVERS } from '../data/resolvers';
import { compareResolvers, type CompareResult } from '../lib/compare';
import { parseInput, queryName, type ParsedInput } from '../lib/domain';
import { createSession, type RecordType } from '../lib/doh';
import { formatTtl } from '../lib/records';
import { byId, setFieldError } from './dom';
import { browserFetch } from './network';
import { logEvent, logNote } from './query-log';
import { dataTable, h, replace, statusTag, type StatusTone } from './render';
import { emitChange, state } from './state';

const nameInput = byId<HTMLInputElement>('compare-name');
const runButton = byId<HTMLButtonElement>('compare-run');
const errorEl = byId('compare-error');
const confirmBox = byId('compare-confirm');
let pending: ParsedInput | null = null;
/** Ids de las líneas del registro de consultas (distintos de los del análisis). */
let logId = 100000;

document.querySelectorAll<HTMLButtonElement>('[data-compare-type]').forEach((b) =>
	b.addEventListener('click', () => {
		document.querySelectorAll<HTMLButtonElement>('[data-compare-type]').forEach((o) => o.setAttribute('aria-pressed', String(o === b)));
	}),
);

const selectedType = () => (document.querySelector<HTMLButtonElement>('[data-compare-type][aria-pressed="true"]')?.dataset.compareType ?? 'A') as RecordType;

// Al terminar un análisis se propone el mismo nombre.
document.addEventListener('dns:change', () => {
	if (nameInput && state.input && !nameInput.dataset.touched) nameInput.value = queryName(state.input);
});
nameInput?.addEventListener('input', () => {
	nameInput.dataset.touched = 'true';
	setFieldError(nameInput, errorEl, null);
});
document.addEventListener('dns:clear', () => {
	if (nameInput) {
		nameInput.value = '';
		delete nameInput.dataset.touched;
	}
	replace(byId('compare-result'));
});

const VERDICT: Record<CompareResult['verdict'], { label: string; tone: StatusTone }> = {
	match: { label: 'Coinciden', tone: 'pass' },
	differ: { label: 'No coinciden', tone: 'warn' },
	partial: { label: 'Incompleto', tone: 'warn' },
	'all-failed': { label: 'Sin respuesta', tone: 'fail' },
};

function render(result: CompareResult): void {
	const v = VERDICT[result.verdict];
	const rows = result.answers.map((a) => [
		h('span', 'font-sans font-medium', a.resolver.name),
		a.ok ? statusTag(a.rcode ?? '—', a.rcode === 'NOERROR' ? 'pass' : 'muted') : statusTag('Error', 'fail'),
		a.ttl !== null ? h('span', null, `${a.ttl} s`, h('span', 'block text-xs text-white/60', formatTtl(a.ttl))) : '—',
		a.ok ? (a.values.length ? a.values.join('\n') : h('span', 'text-white/60', 'Sin datos')) : h('span', 'font-sans text-white/80', a.error ?? ''),
		`${a.ms} ms`,
	]);
	replace(
		byId('compare-result'),
		h('div', 'flex flex-wrap items-center gap-3', statusTag(v.label, v.tone), h('p', 'text-white/80', result.message)),
		h('p', 'mt-2 font-mono text-sm text-white/60', `${result.name} · ${result.type}`),
		dataTable(`${result.type} de ${result.name} en cada resolutor`, [{ label: 'Resolutor', rowHeader: true }, { label: 'Respuesta' }, { label: 'TTL' }, { label: 'Valores', wrap: true }, { label: 'Tiempo' }], rows),
	);
}

async function run(parsed: ParsedInput): Promise<void> {
	if (!runButton) return;
	const name = queryName(parsed);
	const type = selectedType();
	runButton.disabled = true;
	runButton.textContent = 'Comparando…';
	logNote(`$ dig ${name} ${type} @${RESOLVERS.map((r) => r.id).join(' @')}`);
	try {
		const entries = RESOLVERS.map((resolver) => ({
			resolver,
			query: createSession(browserFetch, resolver, {
				limit: 2,
				onEvent: (e) => logEvent({ ...e, id: e.id + logId, name: `${e.name} @${resolver.id}` }),
			}).query,
		}));
		logId += 1000;
		const result = await compareResolvers(entries, name, type);
		state.compare = result;
		render(result);
		emitChange();
	} catch {
		replace(byId('compare-result'), h('p', 'text-white/80', 'No se ha podido hacer la comparación.'));
	} finally {
		runButton.disabled = false;
		runButton.textContent = 'Comparar';
	}
}

runButton?.addEventListener('click', () => {
	if (!nameInput) return;
	if (confirmBox) confirmBox.hidden = true;
	const parsed = parseInput(nameInput.value, RESOLVERS.map((r) => r.name).join(' y '));
	if (!parsed.ok) return setFieldError(nameInput, errorEl, parsed.error);
	const check = parsed.value.check;
	if (check.action === 'block') return setFieldError(nameInput, errorEl, check.reason);
	setFieldError(nameInput, errorEl, null);
	if (check.action === 'confirm') {
		pending = parsed.value;
		const t = byId('compare-confirm-text');
		if (t) t.textContent = check.reason;
		if (confirmBox) confirmBox.hidden = false;
		byId('compare-confirm-yes')?.focus();
		return;
	}
	void run(parsed.value);
});
nameInput?.addEventListener('keydown', (e) => {
	if (e.key === 'Enter') {
		e.preventDefault();
		runButton?.click();
	}
});
byId('compare-confirm-yes')?.addEventListener('click', () => {
	if (confirmBox) confirmBox.hidden = true;
	if (pending) void run(pending);
	pending = null;
});
byId('compare-confirm-no')?.addEventListener('click', () => {
	if (confirmBox) confirmBox.hidden = true;
	pending = null;
});
