/**
 * Datos estructurados WebApplication (schema.org).
 *
 * Se insertan con JavaScript externo porque la CSP no admite scripts en línea.
 * Google ejecuta JavaScript al indexar, así que los lee igualmente.
 */
export function injectJsonLd(): void {
	const data = {
		'@context': 'https://schema.org',
		'@type': 'WebApplication',
		name: 'Consulta DNS y diagnóstico de correo',
		url: 'https://dns.rohdev.es/',
		description:
			'Consulta los registros DNS de un dominio y diagnostica su correo: SPF, DKIM, DMARC, MX y la configuración de Microsoft 365 o Google Workspace. Con DNS sobre HTTPS desde tu navegador.',
		applicationCategory: 'DeveloperApplication',
		operatingSystem: 'Cualquier navegador moderno',
		inLanguage: 'es',
		isAccessibleForFree: true,
		offers: {
			'@type': 'Offer',
			price: '0',
			priceCurrency: 'EUR',
		},
		author: {
			'@type': 'Person',
			name: 'Ruben Onsurbe',
			url: 'https://rohdev.es',
		},
	};

	const script = document.createElement('script');
	script.type = 'application/ld+json';
	script.textContent = JSON.stringify(data);
	document.head.append(script);
}
