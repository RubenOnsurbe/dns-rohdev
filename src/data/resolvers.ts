/**
 * Resolutores DNS sobre HTTPS (DoH) que se consultan directamente desde el navegador.
 *
 * Revisado el 17/12/2026:
 * - Cloudflare: API JSON por GET con la cabecera `Accept: application/dns-json`
 *   (documentación de la API JSON). Responde con `Access-Control-Allow-Origin: *`
 *   (comprobado con una petición real con cabecera Origin; la documentación no habla de CORS).
 * - Google: API JSON por GET en https://dns.google/resolve, sin cabeceras especiales.
 *   Responde con `Access-Control-Allow-Origin: *` (comprobado igual; la documentación no lo menciona).
 * Ninguno necesita petición previa (preflight): GET con `Accept`, que es una cabecera permitida.
 *
 * Si cambias esta lista, actualiza `connect-src` en vercel.json en el mismo commit.
 */
export type ResolverId = 'cloudflare' | 'google';

export interface Resolver {
	id: ResolverId;
	name: string;
	/** Endpoint de la API JSON. */
	url: string;
	format: 'json';
	/** Cabeceras que pide el resolutor (ninguna con datos del usuario). */
	headers: Record<string, string>;
	privacyUrl: string;
	docsUrl: string;
	/** Resumen de su política de privacidad, en una frase. */
	privacySummary: string;
	reviewed: string;
}

export const RESOLVERS: readonly Resolver[] = [
	{
		id: 'cloudflare',
		name: 'Cloudflare',
		url: 'https://cloudflare-dns.com/dns-query',
		format: 'json',
		headers: { Accept: 'application/dns-json' },
		privacyUrl: 'https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/',
		docsUrl: 'https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/',
		privacySummary: 'Dice que borra sus registros de consultas en 25 horas y que no guarda tu IP salvo en una pequeña muestra.',
		reviewed: '2026-12-17',
	},
	{
		id: 'google',
		name: 'Google',
		url: 'https://dns.google/resolve',
		format: 'json',
		headers: { Accept: 'application/dns-json' },
		privacyUrl: 'https://developers.google.com/speed/public-dns/privacy',
		docsUrl: 'https://developers.google.com/speed/public-dns/docs/doh/json',
		privacySummary: 'Dice que borra los registros temporales con tu IP en 24 a 48 horas y guarda una muestra sin IP, solo con la ciudad o región.',
		reviewed: '2026-12-17',
	},
];

export const DEFAULT_RESOLVER: ResolverId = 'cloudflare';

export function getResolver(id: ResolverId): Resolver {
	return RESOLVERS.find((r) => r.id === id) ?? RESOLVERS[0];
}

/** El otro resolutor, para ofrecer repetir la consulta si falla el elegido. */
export function otherResolver(id: ResolverId): Resolver {
	return RESOLVERS.find((r) => r.id !== id) ?? RESOLVERS[0];
}
