import { describe, expect, it } from 'vitest';
import { createSession } from './doh';
import { runProviderChecks } from './providers-check';
import { fakeFetch, noSleep, testResolver, type ZoneTable } from './__fixtures__/doh';
import { rsaPublicKeyB64 } from './__fixtures__/keys';

const q = (table: ZoneTable) => createSession(fakeFetch(table), testResolver, { sleep: noSleep }).query;
const key = await rsaPublicKeyB64(2048);
const sev = (reports: Awaited<ReturnType<typeof runProviderChecks>>, provider: string, id: string) =>
	reports.find((r) => r.provider.id === provider)!.checks.find((c) => c.record.id === id)!.severity;

const msGood: ZoneTable = {
	'example.com|MX': { Answer: [['example.com', 'MX', '0 example-com.mail.protection.outlook.com.']] },
	'example.com|TXT': { Answer: [['example.com', 'TXT', '"v=spf1 include:spf.protection.outlook.com -all"'], ['example.com', 'TXT', '"MS=ms12345678"']] },
	'spf.protection.outlook.com|TXT': { Answer: [['spf.protection.outlook.com', 'TXT', '"v=spf1 ip4:192.0.2.0/24 -all"']] },
	'autodiscover.example.com|CNAME': { Answer: [['autodiscover.example.com', 'CNAME', 'autodiscover.outlook.com.']] },
	'selector1._domainkey.example.com|CNAME': { Answer: [['selector1._domainkey.example.com', 'CNAME', 'selector1-example-com._domainkey.example.onmicrosoft.com.']] },
	'selector2._domainkey.example.com|CNAME': { Answer: [['selector2._domainkey.example.com', 'CNAME', 'selector2-example-com._domainkey.example.n-v1.dkim.mail.microsoft.']] },
	'enterpriseregistration.example.com|CNAME': { Answer: [['enterpriseregistration.example.com', 'CNAME', 'enterpriseregistration.windows.net.']] },
	'enterpriseenrollment.example.com|CNAME': { Answer: [['enterpriseenrollment.example.com', 'CNAME', 'enterpriseenrollment-s.manage.microsoft.com.']] },
	'_sipfederationtls._tcp.example.com|SRV': { Answer: [['_sipfederationtls._tcp.example.com', 'SRV', '100 1 5061 sipfed.online.lync.com.']] },
};

describe('Microsoft 365', () => {
	it('dominio bien configurado', async () => {
		const r = await runProviderChecks(q(msGood), 'example.com');
		const ms = r.find((x) => x.provider.id === 'microsoft365')!;
		expect(ms.inUse).toBe(true);
		for (const id of ['ms-mx', 'ms-spf', 'ms-autodiscover', 'ms-dkim1', 'ms-dkim2', 'ms-enterpriseregistration', 'ms-enterpriseenrollment', 'ms-sipfederation']) {
			expect([id, sev(r, 'microsoft365', id)]).toEqual([id, 'ok']);
		}
		expect(sev(r, 'microsoft365', 'ms-verify')).toBe('info');
		expect(ms.problems).toBe(0);
		// Google no está en uso: lo que falta no es un error.
		const g = r.find((x) => x.provider.id === 'google')!;
		expect(g.inUse).toBe(false);
		expect(g.checks.every((c) => c.severity !== 'error')).toBe(true);
	});

	it('dominio con fallos', async () => {
		const r = await runProviderChecks(
			q({
				'example.com|MX': { Answer: [['example.com', 'MX', '0 example-com.mail.protection.outlook.com.']] },
				'example.com|TXT': { Answer: [['example.com', 'TXT', '"v=spf1 include:_spf.example.net -all"']] },
				'_spf.example.net|TXT': { Answer: [['_spf.example.net', 'TXT', '"v=spf1 -all"']] },
				'autodiscover.example.com|CNAME': { Answer: [['autodiscover.example.com', 'CNAME', 'mail.example.net.']] },
				'enterpriseenrollment.example.com|CNAME': { Answer: [['enterpriseenrollment.example.com', 'CNAME', 'enterpriseenrollment.manage.microsoft.com.']] },
			}),
			'example.com',
		);
		expect(sev(r, 'microsoft365', 'ms-spf')).toBe('error');
		expect(sev(r, 'microsoft365', 'ms-autodiscover')).toBe('warn');
		expect(sev(r, 'microsoft365', 'ms-dkim1')).toBe('warn');
		expect(sev(r, 'microsoft365', 'ms-enterpriseenrollment')).toBe('warn');
		expect(sev(r, 'microsoft365', 'ms-sipfederation')).toBe('missing');
	});
});

describe('Google Workspace', () => {
	it('dominio bien configurado', async () => {
		const r = await runProviderChecks(
			q({
				'example.org|MX': { Answer: [['example.org', 'MX', '1 smtp.google.com.']] },
				'example.org|TXT': { Answer: [['example.org', 'TXT', '"v=spf1 include:_spf.google.com ~all"'], ['example.org', 'TXT', '"google-site-verification=abc123"']] },
				'_spf.google.com|TXT': { Answer: [['_spf.google.com', 'TXT', '"v=spf1 ip4:192.0.2.0/24 ~all"']] },
				'google._domainkey.example.org|TXT': { Answer: [['google._domainkey.example.org', 'TXT', `"v=DKIM1; k=rsa; p=${key}"`]] },
			}),
			'example.org',
		);
		const g = r.find((x) => x.provider.id === 'google')!;
		expect(g.inUse).toBe(true);
		expect(['g-mx', 'g-spf', 'g-dkim'].map((id) => sev(r, 'google', id))).toEqual(['ok', 'ok', 'ok']);
		expect(sev(r, 'google', 'g-verify')).toBe('info');
		expect(r.find((x) => x.provider.id === 'microsoft365')!.inUse).toBe(false);
	});

	it('dominio con fallos (MX antiguo, sin SPF de Google ni DKIM)', async () => {
		const r = await runProviderChecks(
			q({
				'example.org|MX': { Answer: [['example.org', 'MX', '1 aspmx.l.google.com.'], ['example.org', 'MX', '10 mx.example.net.']] },
				'example.org|TXT': { Answer: [['example.org', 'TXT', '"v=spf1 mx -all"']] },
			}),
			'example.org',
		);
		expect(sev(r, 'google', 'g-mx')).toBe('warn');
		expect(sev(r, 'google', 'g-spf')).toBe('error');
		expect(sev(r, 'google', 'g-dkim')).toBe('warn');
	});
});
