import { describe, expect, it } from 'vitest';
import { createSession } from './doh';
import { checkDkim, dkimFindings, evaluateDkim, parseSelectors, rsaKeyBits } from './dkim';
import { fakeFetch, noSleep, testResolver } from './__fixtures__/doh';
import { ed25519PublicKeyB64, rsaPublicKeyB64 } from './__fixtures__/keys';

const key2048 = await rsaPublicKeyB64(2048);
const key1024 = await rsaPublicKeyB64(1024);
const key512 = await rsaPublicKeyB64(512);

describe('longitud de la clave', () => {
	it('lee el módulo RSA del DER', () => {
		expect(rsaKeyBits(key2048)).toBe(2048);
		expect(rsaKeyBits(key1024)).toBe(1024);
		expect(rsaKeyBits('no-es-base64!!')).toBeNull();
	});
});

describe('DKIM', () => {
	it('clave válida de 2048 bits', () => {
		const r = evaluateDkim('google', 'google._domainkey.example.com', `v=DKIM1; k=rsa; p=${key2048}`);
		expect(r.status).toBe('ok');
		expect(r.bits).toBe(2048);
		expect(r.severity).toBe('ok');
	});
	it('clave Ed25519', async () => {
		const r = evaluateDkim('s1', 's1._domainkey.example.com', `v=DKIM1; k=ed25519; p=${await ed25519PublicKeyB64()}`);
		expect(r.status).toBe('ok');
		expect(r.keyType).toBe('ed25519');
	});
	it('clave revocada (p= vacío)', () => {
		const r = evaluateDkim('s1', 's1._domainkey.example.com', 'v=DKIM1; k=rsa; p=');
		expect(r.status).toBe('revoked');
		expect(r.severity).toBe('warn');
	});
	it('clave de 1024 bits: aviso; menor: error', () => {
		expect(evaluateDkim('k1', 'n', `v=DKIM1; p=${key1024}`)).toMatchObject({ status: 'weak', severity: 'warn', bits: 1024 });
		expect(evaluateDkim('k1', 'n', `v=DKIM1; p=${key512}`)).toMatchObject({ status: 'weak', severity: 'error', bits: 512 });
	});
	it('selector inexistente', async () => {
		const s = createSession(fakeFetch({}), testResolver, { sleep: noSleep });
		const r = await checkDkim(s.query, 'example.com', 'selector1');
		expect(r.status).toBe('missing');
		expect(dkimFindings([r])[0].message).toContain('No hemos encontrado DKIM');
	});
	it('clave partida en varias cadenas TXT', async () => {
		const half = Math.floor(key2048.length / 2);
		const s = createSession(
			fakeFetch({ 'google._domainkey.example.com|TXT': { Answer: [['google._domainkey.example.com', 'TXT', `"v=DKIM1; k=rsa; p=${key2048.slice(0, half)}" "${key2048.slice(half)}"`]] } }),
			testResolver,
			{ sleep: noSleep },
		);
		const r = await checkDkim(s.query, 'example.com', 'google');
		expect(r.bits).toBe(2048);
	});
	it('CNAME sin clave al final (DKIM no activado)', async () => {
		const s = createSession(
			fakeFetch({ 'selector1._domainkey.example.com|TXT': { Answer: [['selector1._domainkey.example.com', 'CNAME', 'selector1-example-com._domainkey.example.onmicrosoft.com.']] } }),
			testResolver,
			{ sleep: noSleep },
		);
		const r = await checkDkim(s.query, 'example.com', 'selector1');
		expect(r.status).toBe('no-key');
		expect(r.cname).toBe('selector1-example-com._domainkey.example.onmicrosoft.com');
	});
	it('lee los selectores que escribe el usuario', () => {
		expect(parseSelectors('selector1, Google  k1;k1 mal/selector s2._domainkey.example.com')).toEqual(['selector1', 'google', 'k1', 's2']);
	});
});
