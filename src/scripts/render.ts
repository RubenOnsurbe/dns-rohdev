/**
 * Ayudas para pintar resultados.
 *
 * TODO el contenido que viene de las cabeceras se pinta con textContent: nunca innerHTML.
 * Las cabeceras de un phishing pueden traer HTML o scripts a propósito.
 * Ninguna URL ni dirección de las cabeceras se convierte en enlace.
 */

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

/** Tono de color según el resultado de autenticación. */
export function toneForResult(result: string): StatusTone {
	switch (result.toLowerCase()) {
		case 'pass':
			return 'pass';
		case 'fail':
		case 'hardfail':
		case 'permerror':
			return 'fail';
		case 'softfail':
		case 'neutral':
		case 'policy':
		case 'softpass':
			return 'warn';
		default:
			return 'muted';
	}
}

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
