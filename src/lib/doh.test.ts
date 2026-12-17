import { describe, expect, it } from 'vitest';
import { buildDohUrl, createSession, dohQuery, explainStatus, parseDohJson, parseTxtData, rcodeName } from './doh';
import { dohJson, fakeFetch, noSleep, testResolver } from './__fixtures__/doh';

describe('URL de la consulta', () => {
	it('solo lleva el nombre y el tipo', () => {
		const url = new URL(buildDohUrl(testResolver, 'example.com', 'MX'));
		expect(url.origin + url.pathname).toBe('https://doh.example.net/dns-query');
		expect([...url.searchParams.keys()]).toEqual(['name', 'type']);
		expect(url.searchParams.get('type')).toBe('MX');
	});
	it('codifica el nombre', () => {
		expect(buildDohUrl(testResolver, 'a&b.example.com', 'A')).toContain('name=a%26b.example.com');
	});
});

describe('lectura de respuestas JSON', () => {
	it('lee todos los tipos y quita el punto final', () => {
		const types = [
			['A', '192.0.2.1'],
			['AAAA', '2001:db8::1'],
			['CNAME', 'www.example.org.'],
			['MX', '10 mail.example.com.'],
			['NS', 'ns1.example.net.'],
			['SOA', 'ns1.example.net. hostmaster.example.com. 2026121701 7200 3600 1209600 300'],
			['CAA', '0 issue "letsencrypt.org"'],
			['SRV', '100 1 5061 sipfed.example.net.'],
			['PTR', 'host.example.com.'],
			['HTTPS', '1 . alpn=h3,h2'],
			['SVCB', '1 svc.example.net.'],
			['DS', '2371 13 2 32996839A6D8'],
			['DNSKEY', '257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0d'],
			['TXT', '"v=spf1 -all"'],
		] as const;
		for (const [type, data] of types) {
			const r = parseDohJson(dohJson('example.com', type, { Answer: [['example.com', type, data, 3600]] }));
			expect(r?.answers[0]).toEqual({ name: 'example.com', type, ttl: 3600, data });
		}
	});
	it('marca DNSSEC validado con el bit AD', () => {
		expect(parseDohJson(dohJson('example.com', 'A', { AD: true }))?.ad).toBe(true);
		expect(parseDohJson(dohJson('example.com', 'A'))?.ad).toBe(false);
	});
	it('acepta el comentario como texto o como lista', () => {
		expect(parseDohJson(dohJson('example.com', 'A', { Comment: ['EDE(9): x'] }))?.comment).toBe('EDE(9): x');
		expect(parseDohJson(dohJson('example.com', 'A', { Comment: 'Fallo DNSSEC' }))?.comment).toBe('Fallo DNSSEC');
	});
	it('rechaza respuestas sin forma', () => {
		expect(parseDohJson(null)).toBeNull();
		expect(parseDohJson({ foo: 1 })).toBeNull();
		expect(parseDohJson('texto')).toBeNull();
	});
	it('ignora registros mal formados', () => {
		const r = parseDohJson({ Status: 0, Answer: [{ name: 'x' }, { name: 'example.com.', type: 1, TTL: 5, data: '192.0.2.1' }] });
		expect(r?.answers).toHaveLength(1);
	});
});

describe('TXT', () => {
	it('TXT partido en varias cadenas (Cloudflare)', () => {
		expect(parseTxtData('"v=DKIM1; k=rsa; p=MIIBIjAN" "BgkqhkiG9w0BAQEFAAOC"')).toBe('v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOC');
	});
	it('TXT ya unido y sin comillas (Google)', () => {
		expect(parseTxtData('v=spf1 include:_spf.example.com -all')).toBe('v=spf1 include:_spf.example.com -all');
	});
	it('escapes \\" y \\DDD', () => {
		expect(parseTxtData('"di \\"hola\\""')).toBe('di "hola"');
		expect(parseTxtData('"espa\\195\\177a"')).toBe('españa');
	});
});

describe('códigos de respuesta', () => {
	it('NXDOMAIN, SERVFAIL y NOERROR sin datos', () => {
		expect(rcodeName(3)).toBe('NXDOMAIN');
		expect(explainStatus(3, false)).toBe('El dominio no existe.');
		expect(rcodeName(2)).toBe('SERVFAIL');
		expect(explainStatus(2, false)).toContain('DNSSEC');
		expect(explainStatus(0, false)).toBe('El nombre existe, pero no tiene registros de este tipo.');
	});
	it('una consulta que da NXDOMAIN no es un error de red', async () => {
		const fetch = fakeFetch({});
		const r = await dohQuery(fetch, testResolver, 'nada.example.com', 'A', { sleep: noSleep });
		expect(r.ok && r.response.status).toBe(3);
	});
	it('SERVFAIL con su comentario', async () => {
		const fetch = fakeFetch({ 'roto.example.com|A': { Status: 2, Comment: ['EDE(9): DNSKEY Missing'] } });
		const r = await dohQuery(fetch, testResolver, 'roto.example.com', 'A', { sleep: noSleep });
		expect(r.ok && r.response.status).toBe(2);
		expect(r.ok && r.response.comment).toContain('DNSKEY');
	});
	it('NOERROR sin datos', async () => {
		const fetch = fakeFetch({ 'example.com|AAAA': {} });
		const r = await dohQuery(fetch, testResolver, 'example.com', 'AAAA', { sleep: noSleep });
		expect(r.ok && r.response.status).toBe(0);
		expect(r.ok && r.response.answers).toHaveLength(0);
	});
});

describe('petición, tiempo máximo y reintento', () => {
	it('petición sin credenciales, sin Referer y sin caché', async () => {
		const fetch = fakeFetch({ 'example.com|A': { Answer: [['example.com', 'A', '192.0.2.1']] } });
		await dohQuery(fetch, testResolver, 'example.com', 'A');
		const init = fetch.calls[0].init;
		expect(init.credentials).toBe('omit');
		expect(init.referrerPolicy).toBe('no-referrer');
		expect(init.cache).toBe('no-store');
		expect(init.headers).toEqual({ Accept: 'application/dns-json' });
	});
	it('tiempo agotado y reintento', async () => {
		const fetch = fakeFetch({ 'example.com|A': 'timeout' });
		const r = await dohQuery(fetch, testResolver, 'example.com', 'A', { timeoutMs: 20, sleep: noSleep });
		expect(r.ok).toBe(false);
		expect(!r.ok && r.error.kind).toBe('timeout');
		expect(r.attempts).toBe(2);
	});
	it('reintenta tras un error de red y sale bien', async () => {
		const fetch = fakeFetch({ 'example.com|A': ['network', { Answer: [['example.com', 'A', '192.0.2.1']] }] });
		const sleeps: number[] = [];
		const r = await dohQuery(fetch, testResolver, 'example.com', 'A', { backoffMs: 100, sleep: async (ms) => void sleeps.push(ms) });
		expect(r.ok).toBe(true);
		expect(r.attempts).toBe(2);
		expect(sleeps).toEqual([100]);
	});
	it('reintenta ante 5xx pero no ante 4xx', async () => {
		const f5 = fakeFetch({ 'example.com|A': { http: 503 } });
		const r5 = await dohQuery(f5, testResolver, 'example.com', 'A', { sleep: noSleep });
		expect(r5.attempts).toBe(2);
		const f4 = fakeFetch({ 'example.com|A': { http: 400 } });
		const r4 = await dohQuery(f4, testResolver, 'example.com', 'A', { sleep: noSleep });
		expect(r4.attempts).toBe(1);
		expect(!r4.ok && r4.error.httpStatus).toBe(400);
	});
	it('respuesta que no es JSON', async () => {
		const fetch = fakeFetch({ 'example.com|A': 'garbage' });
		const r = await dohQuery(fetch, testResolver, 'example.com', 'A', { sleep: noSleep });
		expect(!r.ok && r.error.kind).toBe('invalid');
	});
});

describe('sesión de un análisis', () => {
	it('reutiliza las consultas repetidas', async () => {
		const fetch = fakeFetch({ 'example.com|A': { Answer: [['example.com', 'A', '192.0.2.1']] } });
		const s = createSession(fetch, testResolver, { sleep: noSleep });
		await s.query('example.com', 'A');
		const again = await s.query('EXAMPLE.com.', 'A');
		expect(fetch.calls).toHaveLength(1);
		expect(again.cached).toBe(true);
		expect(s.count).toBe(1);
	});
	it('respeta el límite de consultas', async () => {
		const fetch = fakeFetch({});
		const s = createSession(fetch, testResolver, { limit: 2, sleep: noSleep });
		await s.query('a.example.com', 'A');
		await s.query('b.example.com', 'A');
		const third = await s.query('c.example.com', 'A');
		expect(!third.ok && third.error.kind).toBe('limit');
		expect(fetch.calls).toHaveLength(2);
	});
	it('avisa del inicio y el final de cada consulta', async () => {
		const fetch = fakeFetch({});
		const events: string[] = [];
		const s = createSession(fetch, testResolver, { onEvent: (e) => events.push(`${e.phase}:${e.type}:${e.name}`) });
		await s.query('example.com', 'MX');
		expect(events).toEqual(['start:MX:example.com', 'end:MX:example.com']);
	});
});
