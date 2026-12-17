/**
 * Ayudas para pintar resultados. Copiadas de mailheader-rohdev y adaptadas.
 *
 * TODO lo que viene del DNS se pinta con textContent: nunca innerHTML.
 * Un TXT lo escribe cualquiera y puede traer HTML o scripts a propósito.
 * Ningún valor del DNS se convierte en enlace.
 */
import type { Severity } from '../lib/findings';

type Child = Node | string | null | undefined | false;

/** Crea un elemento con clases y contenido de texto (textContent) o hijos. */
export function h<K extends keyof HTMLElementTagNameMap>(
	tag: K,
	className?: string | null,
	...children: Child[]
): HTMLElementTagNameMap[K] {
	const el = document.createElement(tag);
	if (className) el.className = className;
	for (const child of children) {
		if (child === null || child === undefined || child === false) continue;
		el.append(typeof child === 'string' ? document.createTextNode(child) : child);
	}
	return el;
}

/** Vacía un contenedor y pone los nodos nuevos. */
export function replace(container: Element | null, ...nodes: Child[]): void {
	if (!container) return;
	container.replaceChildren(...(nodes.filter(Boolean) as (Node | string)[]));
}

export type StatusTone = 'pass' | 'fail' | 'warn' | 'muted' | 'info';

// Nombres de clase literales: Tailwind solo genera las que encuentra escritas tal cual.
const TONE_CLASS: Record<StatusTone, string> = {
	pass: 'status-pass',
	fail: 'status-fail',
	warn: 'status-warn',
	muted: 'status-muted',
	info: 'status-info',
};

/** Etiqueta de estado en mayúsculas con punto ●: el estado siempre va en texto. */
export function statusTag(label: string, tone: StatusTone): HTMLSpanElement {
	return h('span', `status-tag ${TONE_CLASS[tone]}`, label.toUpperCase());
}

/** Etiquetas de las comprobaciones: OK, ERROR, AVISO, INFO y NO ENCONTRADO. */
export const SEVERITY_TAG: Record<Severity, { label: string; tone: StatusTone }> = {
	ok: { label: 'OK', tone: 'pass' },
	error: { label: 'Error', tone: 'fail' },
	warn: { label: 'Aviso', tone: 'warn' },
	info: { label: 'Info', tone: 'muted' },
	missing: { label: 'No encontrado', tone: 'muted' },
};

export const severityTag = (s: Severity) => statusTag(SEVERITY_TAG[s].label, SEVERITY_TAG[s].tone);

/** Par clave-valor para una lista <dl class="kv">. */
export function kv(dl: HTMLElement, label: string, value: Child | Child[], mono = true): void {
	const dd = h('dd', mono ? null : 'font-sans');
	for (const v of Array.isArray(value) ? value : [value]) {
		if (v === null || v === undefined || v === false) continue;
		dd.append(typeof v === 'string' ? document.createTextNode(v) : v);
	}
	if (!dd.childNodes.length) dd.textContent = '—';
	dl.append(h('dt', null, label), dd);
}

/** Botón de copiar un valor concreto (lo atiende initCopyButtons). */
export function copyButton(value: string, label: string): HTMLButtonElement {
	const b = h('button', 'action-secondary shrink-0 px-2.5 py-1 text-xs', 'Copiar');
	b.type = 'button';
	b.dataset.copyText = value;
	b.setAttribute('aria-label', label);
	return b;
}

export interface Column {
	label: string;
	/** Celda de cabecera de fila (<th scope="row">). */
	rowHeader?: boolean;
	/** Valores largos: con salto de línea. */
	wrap?: boolean;
}

/** Tabla accesible: <caption>, <th scope="col"> y <th scope="row">. */
export function dataTable(caption: string, columns: Column[], rows: Child[][]): HTMLDivElement {
	const table = h('table', 'data-table');
	table.append(h('caption', null, caption));
	const headRow = h('tr');
	for (const c of columns) {
		const th = h('th', null, c.label);
		th.scope = 'col';
		headRow.append(th);
	}
	table.append(h('thead', null, headRow));
	const body = h('tbody');
	for (const row of rows) {
		const tr = h('tr');
		row.forEach((cell, i) => {
			const col = columns[i] ?? { label: '' };
			const el = col.rowHeader ? h('th', col.wrap ? 'cell-wrap' : null) : h('td', col.wrap ? 'cell-wrap' : null);
			if (col.rowHeader) (el as HTMLTableCellElement).scope = 'row';
			if (cell !== null && cell !== undefined && cell !== false) el.append(typeof cell === 'string' ? document.createTextNode(cell) : cell);
			tr.append(el);
		});
		body.append(tr);
	}
	table.append(body);
	return h('div', 'table-wrap', table);
}
