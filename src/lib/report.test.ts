import { describe, expect, it } from 'vitest';
import { RESOLVERS } from '../data/resolvers';
import { createSession } from './doh';
import { parseInput } from './domain';
import { runMailCheck } from './mail-check';
import { lookupRecords } from './records';
import { buildReport, code } from './report';
import { fakeFetch, noSleep, testResolver } from './__fixtures__/doh';

const hostile = '<script>alert(1)</script> `rm` | **negrita**';

describe('informe en Markdown', () => {
	it('valores en código, a prueba de comillas invertidas', () => {
		expect(code('v=spf1 -all')).toBe('`v=spf1 -all`');
		expect(code('a`b')).toBe('``a`b``');
		expect(code('`x`')).toBe('`` `x` ``');
		expect(code('a\nb')).toBe('`a b`');
	});

	it('un TXT con <script> se queda como texto dentro de código', async () => {
		const fetch = fakeFetch({ 'example.com|TXT': { Answer: [['example.com', 'TXT', `"${hostile}"`]] } });
		const session = createSession(fetch, testResolver, { sleep: noSleep });
		const parsed = parseInput('example.com');
		if (!parsed.ok) throw new Error();
		const records = await lookupRecords(session.query, 'example.com', ['TXT']);
		expect(records.results[0].rows[0].value).toBe(hostile);
		const md = buildReport({ input: parsed.value, resolver: RESOLVERS[0], records, mail: null, providers: null, compare: null }, new Date(2026, 11, 17, 10, 5));
		expect(md).toContain('# Informe DNS · example.com');
		expect(md).toContain('17/12/2026 10:05');
		expect(md).toContain('``<script>alert(1)</script> `rm` | **negrita**``');
	});

	it('incluye el diagnóstico de correo', async () => {
		const session = createSession(fakeFetch({ 'example.com|MX': { Answer: [['example.com', 'MX', '0 .']] } }), testResolver, { sleep: noSleep });
		const parsed = parseInput('example.com');
		if (!parsed.ok) throw new Error();
		const mail = await runMailCheck(session.query, 'example.com', ['google']);
		const md = buildReport({ input: parsed.value, resolver: RESOLVERS[0], records: null, mail, providers: null, compare: null }, new Date());
		expect(md).toContain('## Correo');
		expect(md).toContain('MX nulo');
		expect(md).toContain('**ERROR** · SPF');
	});

	it('sin análisis, informe vacío', () => {
		expect(buildReport({ input: null, resolver: null, records: null, mail: null, providers: null, compare: null }, new Date())).toBe('');
	});
});
