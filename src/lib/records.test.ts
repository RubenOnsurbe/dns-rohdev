import { describe, expect, it } from 'vitest';
import { createSession } from './doh';
import { cnameChain, DEFAULT_TYPES, formatTtl, formatValue, lookupRecords } from './records';
import { fakeFetch, noSleep, testResolver } from './__fixtures__/doh';

describe('TTL legible', () => {
	it('segundos, minutos, horas y días', () => {
		expect(formatTtl(30)).toBe('30 s');
		expect(formatTtl(300)).toBe('5 min');
		expect(formatTtl(3600)).toBe('1 h');
		expect(formatTtl(5400)).toBe('1 h 30 min');
		expect(formatTtl(86400)).toBe('1 d');
		expect(formatTtl(90000)).toBe('1 d 1 h');
	});
});

describe('valores', () => {
	it('MX con prioridad y MX nulo', () => {
		expect(formatValue('MX', '10 mail.example.com.')).toMatchObject({ value: 'mail.example.com', priority: 10 });
		expect(formatValue('MX', '0 .').note).toContain('no recibe correo');
	});
	it('TXT partido', () => {
		expect(formatValue('TXT', '"v=spf1 " "-all"').value).toBe('v=spf1 -all');
	});
	it('SRV', () => {
		expect(formatValue('SRV', '100 1 5061 sipfed.example.net.')).toMatchObject({ value: 'sipfed.example.net:5061', priority: 100 });
	});
	it('un TXT con HTML se deja como texto', () => {
		expect(formatValue('TXT', '"<script>alert(1)</script>"').value).toBe('<script>alert(1)</script>');
	});
});

describe('consulta de registros', () => {
	const table = {
		'example.com|A': { AD: true, Answer: [['example.com', 'A', '192.0.2.10', 300]] },
		'example.com|AAAA': { AD: true },
		'example.com|CNAME': { AD: true },
		'example.com|MX': {
			AD: true,
			Answer: [
				['example.com', 'MX', '20 backup.example.com.', 3600],
				['example.com', 'MX', '10 mail.example.com.', 3600],
			],
		},
		'example.com|TXT': { AD: true, Answer: [['example.com', 'TXT', '"v=spf1 -all"']] },
		'example.com|NS': { AD: true, Answer: [['example.com', 'NS', 'ns1.example.net.']] },
		'example.com|SOA': { AD: true, Answer: [['example.com', 'SOA', 'ns1.example.net. hostmaster.example.com. 1 7200 3600 1209600 300']] },
		'example.com|CAA': { AD: true },
	} as const;

	it('ordena MX por prioridad y marca DNSSEC validado', async () => {
		const s = createSession(fakeFetch(table as never), testResolver, { sleep: noSleep });
		const r = await lookupRecords(s.query, 'example.com', DEFAULT_TYPES);
		const mx = r.results.find((t) => t.type === 'MX')!;
		expect(mx.rows.map((row) => row.priority)).toEqual([10, 20]);
		expect(r.dnssec).toBe('validated');
		expect(r.results.find((t) => t.type === 'AAAA')!.status).toBe('empty');
		expect(r.results.find((t) => t.type === 'A')!.rows[0].ttlHuman).toBe('5 min');
	});

	it('NXDOMAIN en todos los tipos', async () => {
		const s = createSession(fakeFetch({}), testResolver, { sleep: noSleep });
		const r = await lookupRecords(s.query, 'nada.example.com', ['A', 'MX']);
		expect(r.nxdomain).toBe(true);
		expect(r.results[0].message).toBe('El dominio no existe.');
	});

	it('cadena CNAME completa hasta el destino', async () => {
		const s = createSession(
			fakeFetch({
				'www.example.com|A': {
					Answer: [
						['www.example.com', 'CNAME', 'cdn.example.net.', 3600],
						['cdn.example.net', 'CNAME', 'edge.example.org.', 60],
						['edge.example.org', 'A', '192.0.2.20', 20],
					],
				},
			}),
			testResolver,
			{ sleep: noSleep },
		);
		const r = await lookupRecords(s.query, 'www.example.com', ['A']);
		expect(r.cnameChain.map((l) => l.to)).toEqual(['cdn.example.net', 'edge.example.org']);
		expect(r.results[0].rows[0].name).toBe('edge.example.org');
		expect(r.dnssec).toBe('not-validated');
	});

	it('protege contra bucles de CNAME', () => {
		const chain = cnameChain('a.example.com', [
			{
				status: 0,
				ad: false,
				truncated: false,
				authority: [],
				comment: null,
				answers: [
					{ name: 'a.example.com', type: 'CNAME', ttl: 1, data: 'b.example.com.' },
					{ name: 'b.example.com', type: 'CNAME', ttl: 1, data: 'a.example.com.' },
				],
			},
		]);
		expect(chain).toHaveLength(2);
	});

	it('error de red en un tipo no rompe el resto', async () => {
		const s = createSession(
			fakeFetch({ 'example.com|A': 'network', 'example.com|MX': { Answer: [['example.com', 'MX', '10 mail.example.com.']] } }),
			testResolver,
			{ sleep: noSleep },
		);
		const r = await lookupRecords(s.query, 'example.com', ['A', 'MX']);
		expect(r.results[0].status).toBe('error');
		expect(r.results[1].status).toBe('ok');
	});
});
