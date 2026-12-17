import { describe, expect, it } from 'vitest';
import { createSession } from './doh';
import { analyzeSpf, parseSpf, spfIncludes } from './spf';
import { fakeFetch, noSleep, testResolver, type ZoneTable } from './__fixtures__/doh';

const txt = (name: string, ...records: string[]): ZoneTable => ({
	[`${name}|TXT`]: { Answer: records.map((r) => [name, 'TXT', `"${r}"`] as [string, 'TXT', string]) },
});

const run = (table: ZoneTable, domain = 'example.com') => analyzeSpf(createSession(fakeFetch(table), testResolver, { sleep: noSleep }).query, domain);
const severities = (fs: { severity: string; message: string }[], s: string) => fs.filter((f) => f.severity === s).map((f) => f.message);

describe('lectura del registro SPF', () => {
	it('desglosa mecanismos, calificadores y modificadores', () => {
		const terms = parseSpf('v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx include:_spf.example.net exists:%{i}.example.org ~all', 'example.com');
		expect(terms.map((t) => t.name)).toEqual(['ip4', 'ip6', 'a', 'mx', 'include', 'exists', 'all']);
		expect(terms.at(-1)?.qualifier).toBe('~');
		expect(terms.reduce((n, t) => n + t.lookups, 0)).toBe(4);
		expect(terms[2].explanation).toContain('example.com');
		expect(terms[4].explanation).toContain('_spf.example.net');
	});
	it('a/24 no es un dominio', () => {
		expect(parseSpf('v=spf1 a/24 -all')[0].value).toBeNull();
	});
	it('detecta IPs mal escritas y mecanismos desconocidos', () => {
		const terms = parseSpf('v=spf1 ip4:300.1.1.1 foo -all');
		expect(terms[0].problem).toContain('IPv4');
		expect(terms[1].kind).toBe('unknown');
	});
});

describe('análisis SPF', () => {
	it('un registro válido', async () => {
		const r = await run({ ...txt('example.com', 'v=spf1 ip4:192.0.2.1 include:_spf.example.net -all'), ...txt('_spf.example.net', 'v=spf1 ip4:198.51.100.0/24 -all') });
		expect(r.totalLookups).toBe(1);
		expect(r.allQualifier).toBe('-');
		expect(severities(r.findings, 'error')).toEqual([]);
		expect(spfIncludes(r.tree, '_spf.example.net')).toBe(true);
	});
	it('sin SPF', async () => {
		const r = await run(txt('example.com', 'google-site-verification=abc'));
		expect(severities(r.findings, 'error')[0]).toContain('No hay registro SPF');
	});
	it('dos registros: error', async () => {
		const r = await run(txt('example.com', 'v=spf1 -all', 'v=spf1 include:_spf.example.net ~all'));
		expect(r.records).toHaveLength(2);
		expect(severities(r.findings, 'error').some((m) => m.includes('2 registros SPF'))).toBe(true);
	});
	it('cuenta las consultas de include anidados', async () => {
		const r = await run({
			...txt('example.com', 'v=spf1 mx include:a.example.net -all'),
			...txt('a.example.net', 'v=spf1 include:b.example.net a ~all'),
			...txt('b.example.net', 'v=spf1 ip4:192.0.2.0/24 exists:x.example.org ~all'),
		});
		// mx + include + include + a + exists = 5
		expect(r.totalLookups).toBe(5);
	});
	it('más de 10 consultas: error', async () => {
		const includes = Array.from({ length: 11 }, (_, i) => `include:s${i}.example.net`).join(' ');
		const table: ZoneTable = { ...txt('example.com', `v=spf1 ${includes} -all`) };
		for (let i = 0; i < 11; i++) Object.assign(table, txt(`s${i}.example.net`, 'v=spf1 ip4:192.0.2.1 -all'));
		const r = await run(table);
		expect(r.totalLookups).toBe(11);
		expect(severities(r.findings, 'error').some((m) => m.includes('11 consultas DNS'))).toBe(true);
	});
	it('aviso cerca del límite', async () => {
		const r = await run({ ...txt('example.com', `v=spf1 ${Array.from({ length: 9 }, (_, i) => `a:h${i}.example.com`).join(' ')} -all`) });
		expect(severities(r.findings, 'warn').some((m) => m.includes('al límite'))).toBe(true);
	});
	it('bucle de include', async () => {
		const r = await run({ ...txt('example.com', 'v=spf1 include:example.org -all'), ...txt('example.org', 'v=spf1 include:example.com -all') });
		expect(severities(r.findings, 'error').some((m) => m.includes('Bucle'))).toBe(true);
	});
	it('include que no resuelve', async () => {
		const r = await run(txt('example.com', 'v=spf1 include:nada.example.net -all'));
		expect(severities(r.findings, 'error').some((m) => m.includes('nada.example.net no tiene registro SPF'))).toBe(true);
	});
	it('+all es un error y ?all un aviso', async () => {
		const plus = await run(txt('example.com', 'v=spf1 +all'));
		expect(severities(plus.findings, 'error').some((m) => m.includes('+all'))).toBe(true);
		const neutral = await run(txt('example.com', 'v=spf1 ip4:192.0.2.1 ?all'));
		expect(severities(neutral.findings, 'warn').some((m) => m.includes('?all'))).toBe(true);
	});
	it('redirect: cuenta la consulta y usa el all del destino', async () => {
		const r = await run({ ...txt('example.com', 'v=spf1 redirect=_spf.example.org'), ...txt('_spf.example.org', 'v=spf1 include:_x.example.net -all'), ...txt('_x.example.net', 'v=spf1 -all') });
		expect(r.totalLookups).toBe(2);
		expect(r.allQualifier).toBe('-');
		expect(r.tree?.children[0].via).toBe('redirect');
	});
	it('TXT partido en varias cadenas', async () => {
		const r = await run({ 'example.com|TXT': { Answer: [['example.com', 'TXT', '"v=spf1 ip4:192.0.2.1 " "include:_spf.example.net -all"']] }, ...txt('_spf.example.net', 'v=spf1 -all') });
		expect(r.totalLookups).toBe(1);
	});
});
