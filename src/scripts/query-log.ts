/**
 * Registro de consultas en vivo: «→ A example.com … 23 ms», una línea por consulta.
 * Todo con textContent.
 */
import { rcodeName, type QueryEvent } from '../lib/doh';
import { byId } from './dom';
import { h } from './render';

const list = () => byId<HTMLOListElement>('query-log');
const lines = new Map<number, HTMLLIElement>();

// Clases literales para que Tailwind las genere.
const RCODE_CLASS = {
	ok: 'query-rcode-ok',
	warn: 'query-rcode-warn',
	fail: 'query-rcode-fail',
	muted: 'query-rcode-muted',
} as const;

export function resetLog(command: string, limit: number): void {
	lines.clear();
	const el = list();
	if (!el) return;
	el.replaceChildren(h('li', 'query-line text-white/60', command));
	setCounter(0, limit);
}

export function setCounter(count: number, limit: number): void {
	const c = byId('log-counter');
	if (c) c.textContent = `${count} / ${limit} consultas`;
}

export function logNote(text: string, tone: keyof typeof RCODE_CLASS = 'muted'): void {
	const el = list();
	if (!el) return;
	el.append(h('li', `query-line ${RCODE_CLASS[tone]}`, text));
	el.scrollTop = el.scrollHeight;
}

export function logEvent(event: QueryEvent): void {
	const el = list();
	if (!el) return;
	if (event.phase === 'start') {
		const li = h(
			'li',
			'query-line is-pending',
			h('span', 'query-arrow', '→'),
			h('span', 'query-type', event.type),
			h('span', 'query-name', event.name),
			h('span', 'query-dots', '…'),
			h('span', 'query-time', ''),
		);
		lines.set(event.id, li);
		el.append(li);
		el.scrollTop = el.scrollHeight;
		return;
	}
	const li = lines.get(event.id);
	const r = event.result;
	if (!li || !r) return;
	li.classList.remove('is-pending');
	const time = li.querySelector('.query-time');
	if (time) time.textContent = `${r.ms} ms`;
	let label: string;
	let tone: keyof typeof RCODE_CLASS;
	if (r.ok) {
		label = rcodeName(r.response.status);
		const empty = r.response.status === 0 && r.response.answers.length === 0;
		tone = r.response.status === 0 ? (empty ? 'muted' : 'ok') : r.response.status === 3 ? 'muted' : 'fail';
		if (empty) label = 'SIN DATOS';
	} else {
		label = r.error.kind === 'timeout' ? 'TIEMPO AGOTADO' : r.error.kind === 'http' ? `HTTP ${r.error.httpStatus ?? ''}`.trim() : 'ERROR DE RED';
		tone = 'fail';
	}
	if (r.attempts > 1) label += ` · ${r.attempts} INTENTOS`;
	li.append(h('span', RCODE_CLASS[tone], label));
}
