import { describe, expect, it } from 'vitest';
import {
	calcIpv6,
	expandIpv6,
	formatAddressCount,
	formatIpv6,
	parseIpv6,
	reversePointer6,
	reverseZone6,
} from './ipv6';
import { classifyIpv6 } from './ranges';

const v6 = (s: string): bigint => {
	const r = parseIpv6(s);
	if (!r.ok) throw new Error(r.error);
	return r.value;
};
const roundtrip = (s: string) => formatIpv6(v6(s));

describe('parseIpv6 + formato RFC 5952', () => {
	it.each([
		['2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1'],
		['2001:DB8::1', '2001:db8::1'],
		['::', '::'],
		['::1', '::1'],
		['0:0:0:0:0:0:0:1', '::1'],
		['1::', '1::'],
		['fe80::1', 'fe80::1'],
		// Un solo grupo a cero no se abrevia.
		['2001:db8:0:1:1:1:1:1', '2001:db8:0:1:1:1:1:1'],
		// La secuencia más larga gana.
		['2001:0:0:1:0:0:0:1', '2001:0:0:1::1'],
		// Si empatan, la primera.
		['2001:db8:0:0:1:0:0:1', '2001:db8::1:0:0:1'],
		['2001:db8::0:1', '2001:db8::1'],
		['::ffff:192.0.2.1', '::ffff:192.0.2.1'],
		['::ffff:c000:201', '::ffff:192.0.2.1'],
		['64:ff9b::192.0.2.33', '64:ff9b::c000:221'],
		['ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
	])('%s → %s', (input, expected) => {
		expect(roundtrip(input)).toBe(expected);
	});

	it('expande', () => {
		expect(expandIpv6(v6('2001:db8::1'))).toBe('2001:0db8:0000:0000:0000:0000:0000:0001');
		expect(expandIpv6(v6('::'))).toBe('0000:0000:0000:0000:0000:0000:0000:0000');
	});

	it.each([
		['2001:db8::1::2', 'Solo puede haber un «::»'],
		['2001:db8:12345::1', 'más de 4 dígitos'],
		['fe80::1%eth0', 'zona'],
		['2001:db8:1:2:3:4:5', '8 grupos'],
		['1:2:3:4:5:6:7:8:9', '8 grupos'],
		['1:2:3:4::5:6:7:8', 'Sobran grupos'],
		[':1::2', 'Falta un grupo'],
		['1::2:', 'Falta un grupo'],
		['2001:db8::g', 'no es válido'],
		['1:::2', ':::'],
		['::ffff:256.0.0.1', 'IPv4 incrustada'],
		['', 'Escribe'],
	])('rechaza %s', (input, message) => {
		const r = parseIpv6(input);
		expect(r.ok).toBe(false);
		if (!r.ok) expect(r.error).toContain(message);
	});
});

describe('calcIpv6', () => {
	it('/64', () => {
		const n = calcIpv6(v6('2001:db8:abcd:12::1'), 64);
		expect(formatIpv6(n.network)).toBe('2001:db8:abcd:12::');
		expect(formatIpv6(n.last)).toBe('2001:db8:abcd:12:ffff:ffff:ffff:ffff');
		expect(n.total).toBe(2n ** 64n);
		expect(formatAddressCount(64)).toBe('2⁶⁴ (18.446.744.073.709.551.616)');
	});

	it('/128', () => {
		const n = calcIpv6(v6('2001:db8::1'), 128);
		expect(formatIpv6(n.network)).toBe('2001:db8::1');
		expect(formatIpv6(n.last)).toBe('2001:db8::1');
		expect(n.total).toBe(1n);
		expect(formatAddressCount(128)).toBe('1');
	});

	it('/48 y /0', () => {
		const n = calcIpv6(v6('2001:db8:1234:5678::'), 48);
		expect(formatIpv6(n.network)).toBe('2001:db8:1234::');
		expect(formatIpv6(n.last)).toBe('2001:db8:1234:ffff:ffff:ffff:ffff:ffff');
		const all = calcIpv6(v6('2001:db8::1'), 0);
		expect(formatIpv6(all.network)).toBe('::');
		expect(all.total).toBe(2n ** 128n);
	});

	it('/120 da un número exacto', () => {
		expect(formatAddressCount(120)).toBe('256');
	});
});

describe('zona inversa', () => {
	it('ip6.arpa', () => {
		expect(reversePointer6(v6('2001:db8::1'))).toBe(
			'1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa',
		);
		expect(reverseZone6(v6('2001:db8::'), 32)).toBe('8.b.d.0.1.0.0.2.ip6.arpa');
		expect(reverseZone6(v6('2001:db8::'), 34)).toBe('8.b.d.0.1.0.0.2.ip6.arpa');
	});
});

describe('classifyIpv6', () => {
	it.each([
		['2001:db8::1', 'documentacion'],
		['3fff::1', 'documentacion'],
		['2a00:1450::1', 'global'],
		['fd12:3456::1', 'ula'],
		['fc00::1', 'ula'],
		['fe80::1', 'link-local'],
		['ff02::1', 'multicast'],
		['::1', 'loopback'],
		['::', 'sin-especificar'],
		['::ffff:192.0.2.1', 'ipv4-mapeada'],
		['2002::1', 'traduccion'],
		['4000::1', 'reservada'],
	])('%s es %s', (address, kind) => {
		expect(classifyIpv6(v6(address)).kind).toBe(kind);
	});
});
