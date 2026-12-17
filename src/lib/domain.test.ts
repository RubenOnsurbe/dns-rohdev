import { describe, expect, it } from 'vitest';
import { checkName, parseInput, punycodeDecode, reverseNameToIp, toAscii, toUnicode, validateName } from './domain';

const domain = (raw: string) => {
	const r = parseInput(raw, 'Cloudflare');
	if (!r.ok || r.value.kind !== 'domain') throw new Error(`No es un dominio: ${raw}`);
	return r.value;
};

describe('extracción del dominio', () => {
	it('dominio tal cual, en minúsculas y sin punto final', () => {
		expect(domain('Example.COM.').ascii).toBe('example.com');
		expect(domain('example.com').extracted).toBeNull();
	});
	it('texto con espacios alrededor', () => {
		expect(domain('   example.com  \n').ascii).toBe('example.com');
	});
	it('espacios dentro del nombre: error', () => {
		const r = parseInput('exam ple.com');
		expect(r.ok).toBe(false);
	});
	it('desde una URL, avisando de lo extraído', () => {
		const d = domain('https://www.example.com/x?y=1#z');
		expect(d.ascii).toBe('www.example.com');
		expect(d.extracted).toContain('www.example.com');
	});
	it('URL con puerto y usuario', () => {
		expect(domain('https://ana@www.example.com:8443/x').ascii).toBe('www.example.com');
	});
	it('sin esquema pero con ruta', () => {
		expect(domain('www.example.com/ruta').ascii).toBe('www.example.com');
	});
	it('desde un correo', () => {
		const d = domain('ana@example.com');
		expect(d.ascii).toBe('example.com');
		expect(d.extracted).toContain('correo');
		expect(domain('mailto:ana@example.org').ascii).toBe('example.org');
		expect(domain('Ana López <ana@example.net>').ascii).toBe('example.net');
	});
	it('nombres con guion bajo (_dmarc, _domainkey)', () => {
		expect(domain('_dmarc.example.com').ascii).toBe('_dmarc.example.com');
	});
	it('nombres no válidos', () => {
		expect(parseInput('').ok).toBe(false);
		expect(parseInput('example..com').ok).toBe(false);
		expect(parseInput('-example.com').ok).toBe(false);
		expect(parseInput('exa$mple.com').ok).toBe(false);
		expect(parseInput(`${'a'.repeat(64)}.com`).ok).toBe(false);
		expect(parseInput('example.123').ok).toBe(false);
		expect(validateName(`${'a.'.repeat(130)}com`).ok).toBe(false);
	});
});

describe('punycode', () => {
	it('convierte a punycode y muestra ambas formas', () => {
		const d = domain('españa.example.com');
		expect(d.ascii).toBe('xn--espaa-rta.example.com');
		expect(d.unicode).toBe('españa.example.com');
	});
	it('decodifica etiquetas xn--', () => {
		expect(punycodeDecode('xn--espaa-rta')).toBe('españa');
		expect(toUnicode('xn--espaa-rta.example')).toBe('españa.example');
		expect(punycodeDecode('normal')).toBe('normal');
	});
	it('ASCII se deja tal cual', () => {
		const r = toAscii('Example.com');
		expect(r.ok && r.value).toBe('example.com');
	});
});

describe('IPs y consulta inversa', () => {
	it('IPv4 pública: PTR en in-addr.arpa', () => {
		const r = parseInput('8.8.4.4');
		expect(r.ok && r.value.kind === 'ip' && r.value.ptrName).toBe('4.4.8.8.in-addr.arpa');
		expect(r.ok && r.value.check.action).toBe('ok');
	});
	it('IPv6 pública: PTR en ip6.arpa', () => {
		const r = parseInput('[2606:4700:4700::1111]');
		expect(r.ok && r.value.kind === 'ip' && r.value.ptrName).toBe(
			'1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2.ip6.arpa',
		);
	});
	it('bloquea el PTR de IPs privadas', () => {
		for (const ip of ['192.168.1.10', '10.0.0.1', '127.0.0.1', 'fd00::1', 'fe80::1', '192.0.2.1']) {
			const r = parseInput(ip);
			expect(r.ok && r.value.check.action).toBe('block');
		}
	});
	it('bloquea también el nombre inverso escrito a mano', () => {
		expect(reverseNameToIp('10.1.168.192.in-addr.arpa')).toEqual({ version: 4, ip: '192.168.1.10' });
		expect(checkName('10.1.168.192.in-addr.arpa').action).toBe('block');
		expect(checkName('4.4.8.8.in-addr.arpa').action).toBe('ok');
	});
});

describe('nombres internos', () => {
	it('bloquea nombres de una sola etiqueta', () => {
		const c = checkName('servidor', 'Cloudflare');
		expect(c.action).toBe('block');
		expect(c.action === 'block' && c.reason).toContain('Cloudflare');
	});
	it('bloquea sufijos reservados', () => {
		for (const n of ['nas.local', 'app.localhost', 'db.internal', 'router.home.arpa', 'a.test', 'a.invalid', 'www.example']) {
			expect(checkName(n).action).toBe('block');
		}
	});
	it('no bloquea los dominios de documentación reales', () => {
		expect(checkName('example.com').action).toBe('ok');
		expect(checkName('local.example.com').action).toBe('ok');
	});
	it('pide confirmación en sufijos habituales de redes internas', () => {
		for (const n of ['nas.lan', 'dc01.corp', 'router.home', 'portal.intranet']) {
			const c = checkName(n, 'Cloudflare');
			expect(c.action).toBe('confirm');
			expect(c.action === 'confirm' && c.reason).toContain('se enviará a Cloudflare');
		}
	});
	it('parseInput lleva el resultado de la comprobación', () => {
		expect(domain('nas.lan').check.action).toBe('confirm');
		expect(domain('servidor.local').check.action).toBe('block');
	});
});
