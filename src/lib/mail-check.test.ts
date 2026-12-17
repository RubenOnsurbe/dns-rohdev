import { describe, expect, it } from 'vitest';
import { createSession } from './doh';
import { analyzeMx, runMailCheck, scoreMail } from './mail-check';
import { finding } from './findings';
import { fakeFetch, noSleep, testResolver, type ZoneTable } from './__fixtures__/doh';
import { rsaPublicKeyB64 } from './__fixtures__/keys';

const q = (table: ZoneTable) => createSession(fakeFetch(table), testResolver, { sleep: noSleep }).query;
const key = await rsaPublicKeyB64(2048);

const good: ZoneTable = {
	'example.com|MX': { Answer: [['example.com', 'MX', '10 mail.example.com.']] },
	'mail.example.com|A': { Answer: [['mail.example.com', 'A', '192.0.2.25']] },
	'mail.example.com|AAAA': {},
	'example.com|TXT': { Answer: [['example.com', 'TXT', '"v=spf1 mx -all"']] },
	'_dmarc.example.com|TXT': { Answer: [['_dmarc.example.com', 'TXT', '"v=DMARC1; p=reject; rua=mailto:d@example.com"']] },
	'google._domainkey.example.com|TXT': { Answer: [['google._domainkey.example.com', 'TXT', `"v=DKIM1; k=rsa; p=${key}"`]] },
	'_smtp._tls.example.com|TXT': { Answer: [['_smtp._tls.example.com', 'TXT', '"v=TLSRPTv1; rua=mailto:tls@example.com"']] },
};

describe('MX', () => {
	it('MX a una IP: error', async () => {
		const r = await analyzeMx(q({ 'example.com|MX': { Answer: [['example.com', 'MX', '10 192.0.2.1.']] } }), 'example.com');
		expect(r.findings[0].severity).toBe('error');
		expect(r.findings[0].message).toContain('IP');
	});
	it('MX a un CNAME: aviso', async () => {
		const r = await analyzeMx(
			q({
				'example.com|MX': { Answer: [['example.com', 'MX', '10 mx.example.com.']] },
				'mx.example.com|A': { Answer: [['mx.example.com', 'CNAME', 'real.example.net.'], ['real.example.net', 'A', '192.0.2.5']] },
				'mx.example.com|AAAA': {},
			}),
			'example.com',
		);
		expect(r.findings.some((f) => f.severity === 'warn' && f.message.includes('CNAME'))).toBe(true);
	});
	it('MX que no resuelve: error', async () => {
		const r = await analyzeMx(q({ 'example.com|MX': { Answer: [['example.com', 'MX', '10 nada.example.com.']] } }), 'example.com');
		expect(r.findings.some((f) => f.severity === 'error' && f.message.includes('no resuelve'))).toBe(true);
	});
	it('sin MX y MX nulo', async () => {
		expect((await analyzeMx(q({ 'example.com|MX': {} }), 'example.com')).findings[0].severity).toBe('error');
		const nul = await analyzeMx(q({ 'example.com|MX': { Answer: [['example.com', 'MX', '0 .']] } }), 'example.com');
		expect(nul.nullMx).toBe(true);
	});
});

describe('diagnóstico completo', () => {
	it('dominio bien configurado', async () => {
		const r = await runMailCheck(q(good), 'example.com', ['selector1', 'google']);
		expect(r.score.errors).toBe(0);
		expect(r.score.warnings).toBe(0);
		expect(r.score.headline).toBe('Tu dominio está bien protegido.');
		expect(r.extras.find((e) => e.id === 'tls-rpt')?.severity).toBe('ok');
		expect(r.extras.find((e) => e.id === 'bimi')?.severity).toBe('missing');
	});
	it('dominio con fallos: problemas ordenados por gravedad', async () => {
		const r = await runMailCheck(q({ 'example.com|MX': { Answer: [['example.com', 'MX', '10 mail.example.com.']] }, 'mail.example.com|A': { Answer: [['mail.example.com', 'A', '192.0.2.25']] } }), 'example.com', ['google']);
		expect(r.score.errors).toBe(2); // sin SPF y sin DMARC
		expect(r.score.headline).toBe('Faltan 2 cosas importantes.');
		expect(r.findings[0].severity).toBe('error');
		expect(r.findings.findIndex((f) => f.severity === 'warn')).toBeGreaterThan(r.findings.findLastIndex((f) => f.severity === 'error'));
	});
	it('frases de la puntuación', () => {
		expect(scoreMail([finding('warn', 'X', 'a')]).headline).toContain('1 cosa que mejorar');
		expect(scoreMail([finding('error', 'X', 'a')]).headline).toBe('Falta 1 cosa importante.');
	});
});

describe('dominio sin correo', () => {
	it('MX nulo y SPF -all: DKIM revocado no es un problema', async () => {
		const r = await runMailCheck(
			q({
				'example.com|MX': { Answer: [['example.com', 'MX', '0 .']] },
				'example.com|TXT': { Answer: [['example.com', 'TXT', '"v=spf1 -all"']] },
				'_dmarc.example.com|TXT': { Answer: [['_dmarc.example.com', 'TXT', '"v=DMARC1; p=reject"']] },
				'selector1._domainkey.example.com|TXT': { Answer: [['selector1._domainkey.example.com', 'TXT', '"v=DKIM1; p="']] },
			}),
			'example.com',
			['selector1'],
		);
		expect(r.score.errors).toBe(0);
		expect(r.score.warnings).toBe(0);
		expect(r.score.headline).toBe('Tu dominio está bien protegido.');
	});
});
