/**
 * Enlace compartido: el dominio va en el fragmento (#example.com), que el navegador
 * nunca envía al servidor. La página solo lo lee al cargar y nunca lo escribe por su cuenta:
 * «Copiar enlace» copia la URL al portapapeles sin tocar la barra de direcciones.
 */
import { copyWithFeedback } from './dom';

/** Ids de secciones y pestañas: un fragmento con estos nombres no es un cálculo compartido. */
const SECTION_IDS = new Set([
	'consultar',
	'resultados',
	'herramienta-tabs',
	'registros',
	'correo',
	'proveedores',
	'comparar',
	'exportar',
	'como-funciona',
	'faq',
	'contenido',
]);

/** Valor compartido en el fragmento al cargar la página, o `null`. */
export function readSharedValue(): string | null {
	const raw = window.location.hash.slice(1);
	if (!raw || SECTION_IDS.has(raw)) return null;
	try {
		const value = decodeURIComponent(raw).trim();
		// Límite de longitud: un dominio nunca ocupa más de 253 caracteres.
		return value && value.length <= 253 && !/\s/.test(value) ? value : null;
	} catch {
		return null;
	}
}

export function buildShareLink(value: string): string {
	return `${window.location.origin}${window.location.pathname}#${value}`;
}

export function copyShareLink(button: HTMLButtonElement, value: string): void {
	void copyWithFeedback(button, buildShareLink(value));
}
