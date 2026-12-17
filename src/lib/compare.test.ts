import { describe, expect, it } from 'vitest';
import { compareResolvers, normalizeValue } from './compare';
import { createSession } from './doh';
import { fakeFetch, noSleep, otherTestResolver, testResolver, type ZoneTable } from './__fixtures__/doh';

const entries = (a: ZoneTable, b: ZoneTable) => [
	{ resolver: testResolver, query: createSession(fakeFetch(a), testResolver, { sleep: noSleep }).query },
	{ resolver: otherTestResolver, query: createSession(fakeFetch(b), otherTestResolver, { sleep: noSleep }).query },
];

describe('comparar resolutores', () => {
	it('coincidencia (aunque cambie el orden, el TTL y las mayúsculas)', async () => {
		const r = await compareResolvers(
			entries(
				{ 'example.com|MX': { Answer: [['example.com', 'MX', '10 Mail.example.com.', 300], ['example.com', 'MX', '20 b.example.com.', 300]] } },
				{ 'example.com|MX': { Answer: [['example.com', 'MX', '20 b.example.com.', 120], ['example.com', 'MX', '10 mail.example.com.', 120]] } },
			),
			'example.com',
			'MX',
		);
		expect(r.verdict).toBe('match');
		expect(r.answers.map((a) => a.ttl)).toEqual([300, 120]);
	});
	it('diferencia (propagación pendiente)', async () => {
		const r = await compareResolvers(
			entries({ 'example.com|A': { Answer: [['example.com', 'A', '192.0.2.1']] } }, { 'example.com|A': { Answer: [['example.com', 'A', '192.0.2.99']] } }),
			'example.com',
			'A',
		);
		expect(r.verdict).toBe('differ');
		expect(r.message).toContain('no coinciden');
	});
	it('fallo de uno de ellos', async () => {
		const r = await compareResolvers(entries({ 'example.com|A': { Answer: [['example.com', 'A', '192.0.2.1']] } }, { 'example.com|A': 'network' }), 'example.com', 'A');
		expect(r.verdict).toBe('partial');
		expect(r.answers[1].ok).toBe(false);
		expect(r.message).toContain('Google');
	});
	it('fallo de todos', async () => {
		const r = await compareResolvers(entries({ 'example.com|A': 'network' }, { 'example.com|A': { http: 503 } }), 'example.com', 'A');
		expect(r.verdict).toBe('all-failed');
	});
	it('TXT partido o no cuenta igual', () => {
		expect(normalizeValue('TXT', '"v=spf1 " "-all"')).toBe(normalizeValue('TXT', 'v=spf1 -all'));
	});
});
