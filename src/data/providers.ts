/**
 * Registros esperados de Microsoft 365 y Google Workspace.
 *
 * Revisado el 17/12/2026 contra la documentación oficial (enlaces en cada registro).
 * Los proveedores cambian estos valores: revísalos antes de tocar nada.
 *
 * Notas de la revisión:
 * - Microsoft 365, MX: la documentación da <token>.mail.protection.outlook.com. Los dominios con
 *   SMTP DANE + DNSSEC usan <token>.<partición>-v1.mx.microsoft (ejemplo de la doc:
 *   contosotest-com.o-v1.mx.microsoft).
 * - Microsoft 365, DKIM: formato antiguo selector1-<dominio>._domainkey.<inicial>.onmicrosoft.com;
 *   desde mayo de 2025, en dominios nuevos, selector1-<dominio>._domainkey.<inicial>.<x>-v1.dkim.mail.microsoft.
 * - Microsoft 365, _sipfederationtls._tcp: según Microsoft, solo para inquilinos en modo «solo Teams».
 *   _sip._tls ya no aparece en su documentación: solo se informa de si existe.
 * - Microsoft 365, TXT MS=: la documentación no da el formato; el valor lo da el asistente de dominios.
 * - Intune: enterpriseenrollment-s.manage.microsoft.com es el destino preferido; sin «-s» o
 *   manage.microsoft.com también funcionan, pero piden una confirmación al usuario.
 * - Google Workspace, MX: smtp.google.com (prioridad 1). Los valores antiguos que empiezan por
 *   «aspmx» siguen admitidos.
 */
import type { RecordType } from '../lib/doh';

export type CheckKind = 'mx' | 'spf-include' | 'cname' | 'txt' | 'srv' | 'dkim-txt';
export type Requirement = 'required' | 'recommended' | 'optional' | 'info';

export interface ExpectedRecord {
	id: string;
	label: string;
	/** Prefijo antes del dominio («autodiscover»), o vacío para el propio dominio. */
	prefix: string;
	type: RecordType;
	kind: CheckKind;
	/** Lo esperado, en texto para mostrar. */
	expected: string;
	/** Patrón que debe cumplir el valor encontrado (en minúsculas y sin punto final). */
	match: RegExp | null;
	/** Para spf-include: el dominio del include. */
	include?: string;
	/** Valores que funcionan pero no son los recomendados, con la explicación. */
	acceptable?: { match: RegExp; note: string };
	requirement: Requirement;
	why: string;
	docsUrl: string;
}

export interface Provider {
	id: 'microsoft365' | 'google';
	name: string;
	reviewed: string;
	/** MX que indica que el dominio usa este proveedor. */
	detect: RegExp;
	records: ExpectedRecord[];
}

const MS_DNS = 'https://learn.microsoft.com/es-es/microsoft-365/enterprise/external-domain-name-system-records';
const MS_DKIM = 'https://learn.microsoft.com/es-es/defender-office-365/email-authentication-dkim-configure';
const MS_DANE = 'https://learn.microsoft.com/es-es/purview/how-smtp-dane-works';
const MS_INTUNE = 'https://learn.microsoft.com/es-es/intune/intune-service/enrollment/windows-enrollment-create-cname';
const MS_ANY_HOST = 'https://learn.microsoft.com/es-es/microsoft-365/admin/get-help-with-domains/create-dns-records-at-any-dns-hosting-provider';

const MS_MX = /(\.mail\.protection\.outlook\.com|\.mx\.microsoft)$/;
const MS_DKIM_TARGET = (n: 1 | 2) => new RegExp(`^selector${n}-[a-z0-9-]+\\._domainkey\\.[a-z0-9-]+\\.(onmicrosoft\\.com|[a-z0-9]+-v1\\.dkim\\.mail\\.microsoft)$`);

export const PROVIDERS: readonly Provider[] = [
	{
		id: 'microsoft365',
		name: 'Microsoft 365',
		reviewed: '2026-12-17',
		detect: MS_MX,
		records: [
			{
				id: 'ms-mx',
				label: 'MX',
				prefix: '',
				type: 'MX',
				kind: 'mx',
				expected: '<token>.mail.protection.outlook.com (o <token>.<x>-v1.mx.microsoft con DNSSEC)',
				match: MS_MX,
				requirement: 'required',
				why: 'Hace que el correo de tu dominio llegue a Exchange Online.',
				docsUrl: MS_DANE,
			},
			{
				id: 'ms-spf',
				label: 'SPF',
				prefix: '',
				type: 'TXT',
				kind: 'spf-include',
				expected: 'include:spf.protection.outlook.com',
				match: null,
				include: 'spf.protection.outlook.com',
				requirement: 'required',
				why: 'Autoriza a Microsoft 365 a enviar correo en nombre de tu dominio.',
				docsUrl: MS_DNS,
			},
			{
				id: 'ms-autodiscover',
				label: 'Autodiscover',
				prefix: 'autodiscover',
				type: 'CNAME',
				kind: 'cname',
				expected: 'CNAME a autodiscover.outlook.com',
				match: /^autodiscover\.outlook\.com$/,
				requirement: 'recommended',
				why: 'Permite que Outlook configure el buzón solo. Microsoft lo marca como opcional, pero muy recomendable.',
				docsUrl: MS_ANY_HOST,
			},
			{
				id: 'ms-dkim1',
				label: 'DKIM selector1',
				prefix: 'selector1._domainkey',
				type: 'CNAME',
				kind: 'cname',
				expected: 'CNAME a selector1-<dominio>._domainkey.<inquilino>.onmicrosoft.com o …dkim.mail.microsoft',
				match: MS_DKIM_TARGET(1),
				requirement: 'recommended',
				why: 'Firma tus correos con DKIM. Sin él, Microsoft firma con su dominio y DMARC no se alinea por DKIM.',
				docsUrl: MS_DKIM,
			},
			{
				id: 'ms-dkim2',
				label: 'DKIM selector2',
				prefix: 'selector2._domainkey',
				type: 'CNAME',
				kind: 'cname',
				expected: 'CNAME a selector2-<dominio>._domainkey.<inquilino>.onmicrosoft.com o …dkim.mail.microsoft',
				match: MS_DKIM_TARGET(2),
				requirement: 'recommended',
				why: 'Segunda clave DKIM: Microsoft rota entre selector1 y selector2.',
				docsUrl: MS_DKIM,
			},
			{
				id: 'ms-enterpriseregistration',
				label: 'Registro de dispositivos (Intune)',
				prefix: 'enterpriseregistration',
				type: 'CNAME',
				kind: 'cname',
				expected: 'CNAME a enterpriseregistration.windows.net',
				match: /^enterpriseregistration\.windows\.net$/,
				requirement: 'optional',
				why: 'Registro de dispositivos en Microsoft Entra. Necesario si usas acceso condicional.',
				docsUrl: MS_INTUNE,
			},
			{
				id: 'ms-enterpriseenrollment',
				label: 'Inscripción de dispositivos (Intune)',
				prefix: 'enterpriseenrollment',
				type: 'CNAME',
				kind: 'cname',
				expected: 'CNAME a enterpriseenrollment-s.manage.microsoft.com',
				match: /^enterpriseenrollment-s\.manage\.microsoft\.com$/,
				acceptable: {
					match: /^(enterpriseenrollment\.manage\.microsoft\.com|manage\.microsoft\.com)$/,
					note: 'Funciona, pero el usuario tendrá que confirmar un mensaje al inscribir el equipo. Microsoft recomienda enterpriseenrollment-s.manage.microsoft.com.',
				},
				requirement: 'optional',
				why: 'Facilita la inscripción de equipos Windows en Intune. No hace falta con la inscripción automática.',
				docsUrl: MS_INTUNE,
			},
			{
				id: 'ms-sipfederation',
				label: 'Federación de Teams',
				prefix: '_sipfederationtls._tcp',
				type: 'SRV',
				kind: 'srv',
				expected: 'SRV 100 1 5061 sipfed.online.lync.com',
				match: /^sipfed\.online\.lync\.com:5061$/,
				requirement: 'optional',
				why: 'Federación con otras organizaciones en Teams. Según Microsoft, solo para inquilinos en modo «solo Teams».',
				docsUrl: MS_DNS,
			},
			{
				id: 'ms-sip',
				label: 'SIP (Skype for Business)',
				prefix: '_sip._tls',
				type: 'SRV',
				kind: 'srv',
				expected: 'Ya no aparece en la documentación de Microsoft',
				match: null,
				requirement: 'info',
				why: 'Registro heredado de Skype for Business Online. Teams no lo necesita.',
				docsUrl: MS_DNS,
			},
			{
				id: 'ms-verify',
				label: 'Verificación del dominio',
				prefix: '',
				type: 'TXT',
				kind: 'txt',
				expected: 'TXT que empieza por MS= (te lo da el asistente de dominios)',
				match: /^ms=/i,
				requirement: 'info',
				why: 'Demuestra que el dominio es tuyo al añadirlo a Microsoft 365.',
				docsUrl: MS_ANY_HOST,
			},
		],
	},
	{
		id: 'google',
		name: 'Google Workspace',
		reviewed: '2026-12-17',
		detect: /(^|\.)smtp\.google\.com$|aspmx[a-z0-9.-]*\.google(mail)?\.com$/,
		records: [
			{
				id: 'g-mx',
				label: 'MX',
				prefix: '',
				type: 'MX',
				kind: 'mx',
				expected: 'smtp.google.com con prioridad 1 (los antiguos aspmx… siguen valiendo)',
				match: /(^|\.)smtp\.google\.com$|aspmx[a-z0-9.-]*\.google(mail)?\.com$/,
				requirement: 'required',
				why: 'Hace que el correo de tu dominio llegue a Gmail.',
				docsUrl: 'https://support.google.com/a/answer/174125?hl=es',
			},
			{
				id: 'g-spf',
				label: 'SPF',
				prefix: '',
				type: 'TXT',
				kind: 'spf-include',
				expected: 'include:_spf.google.com',
				match: null,
				include: '_spf.google.com',
				requirement: 'required',
				why: 'Autoriza a Google a enviar correo en nombre de tu dominio.',
				docsUrl: 'https://support.google.com/a/answer/33786?hl=es',
			},
			{
				id: 'g-dkim',
				label: 'DKIM',
				prefix: 'google._domainkey',
				type: 'TXT',
				kind: 'dkim-txt',
				expected: 'TXT v=DKIM1; k=rsa; p=… (selector google, 2048 bits)',
				match: null,
				requirement: 'recommended',
				why: 'Firma tus correos. Se genera en la consola de administración y hay que activarlo después de publicarlo.',
				docsUrl: 'https://support.google.com/a/answer/174124?hl=es',
			},
			{
				id: 'g-verify',
				label: 'Verificación del dominio',
				prefix: '',
				type: 'TXT',
				kind: 'txt',
				expected: 'TXT google-site-verification=… (te lo da la consola de administración)',
				match: /^google-site-verification=/i,
				requirement: 'info',
				why: 'Demuestra que el dominio es tuyo. Google pide mantenerlo hasta que se verifique.',
				docsUrl: 'https://support.google.com/a/answer/183895?hl=es',
			},
		],
	},
];
