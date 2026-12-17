/**
 * Utilidades de interfaz compartidas por todas las herramientas.
 * Todo se pinta con textContent: nunca innerHTML.
 * Nada se envía, se guarda ni se registra en la consola.
 */

export const byId = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T | null;

/** Formato español para números (puntos de millar). */
export const formatNumber = (n: number | bigint) => n.toLocaleString('es-ES');

/** Copia texto al portapapeles y da respuesta en el botón. */
export async function copyWithFeedback(button: HTMLButtonElement, text: string): Promise<void> {
	const original = button.dataset.label ?? button.textContent ?? 'Copiar';
	button.dataset.label = original;
	const live = byId('copy-live');
	try {
		await navigator.clipboard.writeText(text);
		button.textContent = 'Copiado';
		button.classList.add('success');
		if (live) {
			live.textContent = '';
			live.textContent = 'Copiado al portapapeles.';
		}
	} catch {
		button.textContent = 'No se pudo copiar';
		if (live) live.textContent = 'No se pudo copiar. Selecciona el texto y cópialo a mano.';
	}
	window.setTimeout(() => {
		button.textContent = original;
		button.classList.remove('success');
	}, 2000);
}

/**
 * Botones de copiar por delegación:
 * - data-copy="id": copia el textContent del elemento con ese id.
 * - data-copy-text="texto": copia ese texto.
 */
export function initCopyButtons(): void {
	document.addEventListener('click', (event) => {
		const target = event.target instanceof Element ? event.target.closest('button[data-copy], button[data-copy-text]') : null;
		if (!(target instanceof HTMLButtonElement) || target.disabled) return;
		const text = target.dataset.copyText ?? (target.dataset.copy ? byId(target.dataset.copy)?.textContent : '') ?? '';
		if (text && text !== '—') void copyWithFeedback(target, text);
	});
}

/** Pone el valor de un resultado y activa o desactiva su botón de copiar. */
export function setValue(id: string, value: string | null): void {
	const el = byId(id);
	if (!el) return;
	el.textContent = value ?? '—';
	document.querySelectorAll<HTMLButtonElement>(`button[data-copy="${id}"]`).forEach((b) => {
		b.disabled = value === null;
	});
}

/** Muestra u oculta el error de un campo, con aria-invalid. */
export function setFieldError(input: HTMLElement, errorEl: HTMLElement | null, message: string | null): void {
	input.setAttribute('aria-invalid', message ? 'true' : 'false');
	if (errorEl) errorEl.textContent = message ?? '';
}

/** Retrasa una función: para no mostrar errores a medio escribir. */
export function debounce<A extends unknown[]>(fn: (...args: A) => void, ms: number): (...args: A) => void {
	let timer: number | undefined;
	return (...args: A) => {
		window.clearTimeout(timer);
		timer = window.setTimeout(() => fn(...args), ms);
	};
}

/** «Borrar todo»: cada herramienta escucha este evento y se vacía. */
export const CLEAR_EVENT = 'mail:clear';
export const onClearAll = (handler: () => void) => document.addEventListener(CLEAR_EVENT, handler);
export const clearAll = () => document.dispatchEvent(new Event(CLEAR_EVENT));
