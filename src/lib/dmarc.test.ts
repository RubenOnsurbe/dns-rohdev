import { describe, expect, it } from 'vitest';
import { createSession } from './doh';
import { analyzeDmarc, dmarcCandidates, explainTag, parseDmarc } from './dmarc';
import { fakeFetch, noSleep, testResolver, type ZoneTable } from './__fixtures__/doh';

const txt = (name: string, ...records: string[]): ZoneTable => ({
	[`${name}|TXT`]: { Answer: records.map((r) => [name, 'TXT', `"${r}"`] as [string, 'TXT', string]) },
});
const run = (table: ZoneTable, domain = 'example.com') => analyzeDmarc(createSession(fakeFetch(table), testResolver, { sleep: noSleep }).query, domain);
const msgs = (fs: { severity: string; message: string }[], s: string) => fs.filter((f) => f.severity === s).map((f) => f.message).join(' | ');

describe('DMARC', () => {
	it('interpreta todas las etiquetas', async () => {
		const r = await run(
			txt('_dmarc.example.com', 'v=DMARC1; p=reject; sp=quarantine; pct=50; adkim=s; aspf=r; rua=mailto:dmarc@example.com,mailto:b@example.net; ruf=mailto:f@example.com; fo=1'),
		);
		expect(r.policy).toBe('reject');
		expect(r.subdomainPolicy).toBe('quarantine');
		expect(r.pct).toBe(50);
		expect(r.adkim).toBe('s');
		expect(r.aspf).toBe('r');
		expect(r.rua).toEqual(['mailto:dmarc@example.com', 'mailto:b@example.net']);
		expect(r.ruf).toEqual(['mailto:f@example.com']);
		expect(msgs(r.findings, 'warn')).toContain('pct=50');
		expect(msgs(r.findings, 'info')).toContain('estricta');
		expect(explainTag('p', 'reject')).toContain('rechazar');
		expect(explainTag('fo', '1')).toContain('informes');
	});
	it('registro ausente', async () => {
		const r = await run({});
		expect(r.foundAt).toBeNull();
		expect(msgs(r.findings, 'error')).toContain('No hay DMARC');
	});
	it('p=none: no protege', async () => {
		const r = await run(txt('_dmarc.example.com', 'v=DMARC1; p=none; rua=mailto:d@example.com'));
		expect(msgs(r.findings, 'warn')).toContain('none: no protege');
	});
	it('sin rua: aviso', async () => {
		const r = await run(txt('_dmarc.example.com', 'v=DMARC1; p=quarantine'));
		expect(msgs(r.findings, 'warn')).toContain('No hay rua');
	});
	it('varias políticas: error', async () => {
		const r = await run(txt('_dmarc.example.com', 'v=DMARC1; p=reject', 'v=DMARC1; p=none'));
		expect(msgs(r.findings, 'error')).toContain('2 registros DMARC');
	});
	it('política no válida y etiqueta repetida', () => {
		expect(parseDmarc('v=DMARC1; p=bloquear').errors.join(' ')).toContain('no es válida');
		expect(parseDmarc('v=DMARC1; p=none; p=reject').errors.join(' ')).toContain('repetida');
		expect(parseDmarc('p=none; v=DMARC1').errors.join(' ')).toContain('empezar por v=DMARC1');
	});
	it('subdominio sin DMARC propio: hereda el del dominio superior', async () => {
		const r = await run(txt('_dmarc.example.com', 'v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com'), 'mail.example.com');
		expect(r.inherited).toBe(true);
		expect(r.foundAt).toBe('_dmarc.example.com');
		// Al heredar, cuenta la política de subdominios.
		expect(msgs(r.findings, 'warn')).toContain('none');
		expect(dmarcCandidates('a.b.example.com')).toEqual(['a.b.example.com', 'b.example.com', 'example.com']);
	});
	it('sp=none con p estricta: aviso', async () => {
		const r = await run(txt('_dmarc.example.com', 'v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com'));
		expect(msgs(r.findings, 'warn')).toContain('subdominios');
	});
});
