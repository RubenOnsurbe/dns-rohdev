import { describe, expect, it } from 'vitest';
import {
	calcIpv4,
	formatIpv4,
	ipv4Class,
	ipv4InNetwork,
	maskToPrefix,
	parseIpv4,
	parseMask,
	prefixForHosts,
	prefixToMask,
	prefixToWildcard,
	reversePointer,
	reverseZone,
	toBinary,
	toHex,
	wildcardToPrefix,
} from './ipv4';

const ip = (s: string): number => {
	const r = parseIpv4(s);
	if (!r.ok) throw new Error(r.error);
	return r.value;
};

const calc = (s: string, prefix: number) => {
	const n = calcIpv4(ip(s), prefix);
	return {
		network: formatIpv4(n.network),
		broadcast: formatIpv4(n.broadcast),
		first: formatIpv4(n.firstUsable),
		last: formatIpv4(n.lastUsable),
		hosts: n.usableHosts,
		total: n.totalAddresses,
		mask: formatIpv4(n.mask),
		wildcard: formatIpv4(n.wildcard),
	};
};

describe('parseIpv4', () => {
	it('acepta direcciones válidas y bordes', () => {
		expect(ip('0.0.0.0')).toBe(0);
		expect(ip('255.255.255.255')).toBe(0xffffffff);
		expect(ip(' 192.168.1.10 ')).toBe(0xc0a8010a);
	});

	it.each([
		['256.1.1.1', 'máximo es 255'],
		['1.2.3', '4 octetos'],
		['1.2.3.4.5', '4 octetos'],
		['010.0.0.1', 'ceros a la izquierda'],
		['1..2.3', 'Falta un octeto'],
		['1.2.3.a', 'no es un número'],
		['1.2.3.-1', 'no es un número'],
		['1.2.3. 4', 'no es un número'],
		['', 'Escribe'],
	])('rechaza %s', (input, message) => {
		const r = parseIpv4(input);
		expect(r.ok).toBe(false);
		if (!r.ok) expect(r.error).toContain(message);
	});

	it('el mensaje de octeto fuera de rango es claro', () => {
		const r = parseIpv4('256.1.1.1');
		expect(r.ok).toBe(false);
		if (!r.ok) expect(r.error).toBe('El octeto 256 no es válido: el máximo es 255.');
	});
});

describe('calcIpv4', () => {
	it('192.168.1.10/24', () => {
		expect(calc('192.168.1.10', 24)).toEqual({
			network: '192.168.1.0',
			broadcast: '192.168.1.255',
			first: '192.168.1.1',
			last: '192.168.1.254',
			hosts: 254,
			total: 256,
			mask: '255.255.255.0',
			wildcard: '0.0.0.255',
		});
	});

	it('/0', () => {
		expect(calc('203.0.113.7', 0)).toEqual({
			network: '0.0.0.0',
			broadcast: '255.255.255.255',
			first: '0.0.0.1',
			last: '255.255.255.254',
			hosts: 4294967294,
			total: 4294967296,
			mask: '0.0.0.0',
			wildcard: '255.255.255.255',
		});
	});

	it('/8', () => {
		const r = calc('10.20.30.40', 8);
		expect(r.network).toBe('10.0.0.0');
		expect(r.broadcast).toBe('10.255.255.255');
		expect(r.hosts).toBe(16777214);
	});

	it('/30 tiene 2 hosts', () => {
		expect(calc('192.0.2.5', 30)).toMatchObject({
			network: '192.0.2.4',
			broadcast: '192.0.2.7',
			first: '192.0.2.5',
			last: '192.0.2.6',
			hosts: 2,
			total: 4,
		});
	});

	it('/31 tiene 2 hosts (RFC 3021)', () => {
		expect(calc('192.0.2.5', 31)).toMatchObject({
			network: '192.0.2.4',
			first: '192.0.2.4',
			last: '192.0.2.5',
			hosts: 2,
			total: 2,
		});
	});

	it('/32 tiene 1 host', () => {
		expect(calc('192.0.2.5', 32)).toMatchObject({
			network: '192.0.2.5',
			first: '192.0.2.5',
			last: '192.0.2.5',
			hosts: 1,
			total: 1,
			mask: '255.255.255.255',
			wildcard: '0.0.0.0',
		});
	});

	it('red alta sin desbordar el signo (255.255.255.0/25)', () => {
		expect(calc('255.255.255.200', 25)).toMatchObject({
			network: '255.255.255.128',
			broadcast: '255.255.255.255',
			hosts: 126,
		});
	});

	it('/20 y /27 (casos de referencia)', () => {
		expect(calc('172.16.37.200', 20)).toMatchObject({
			network: '172.16.32.0',
			broadcast: '172.16.47.255',
			first: '172.16.32.1',
			last: '172.16.47.254',
			hosts: 4094,
		});
		expect(calc('10.1.1.100', 27)).toMatchObject({
			network: '10.1.1.96',
			broadcast: '10.1.1.127',
			hosts: 30,
			mask: '255.255.255.224',
		});
	});
});

describe('máscara ↔ prefijo ↔ wildcard', () => {
	it('ida y vuelta en los 33 prefijos', () => {
		for (let p = 0; p <= 32; p += 1) {
			const mask = prefixToMask(p);
			const wildcard = prefixToWildcard(p);
			expect(maskToPrefix(mask)).toBe(p);
			expect(wildcardToPrefix(wildcard)).toBe(p);
			expect((mask ^ wildcard) >>> 0).toBe(0xffffffff);
			const r = parseMask(formatIpv4(mask));
			expect(r).toEqual({ ok: true, value: p });
		}
	});

	it('valores concretos', () => {
		expect(formatIpv4(prefixToMask(26))).toBe('255.255.255.192');
		expect(formatIpv4(prefixToWildcard(26))).toBe('0.0.0.63');
		expect(formatIpv4(prefixToMask(12))).toBe('255.240.0.0');
	});

	it.each(['255.0.255.0', '255.255.255.1', '0.255.255.255', '255.255.254.255'])(
		'rechaza la máscara no contigua %s',
		(mask) => {
			const r = parseMask(mask);
			expect(r.ok).toBe(false);
			if (!r.ok) expect(r.error).toContain('no es contigua');
		},
	);
});

describe('representaciones', () => {
	it('binario, hexadecimal y zonas inversas', () => {
		const a = ip('192.168.1.10');
		expect(toBinary(a)).toBe('11000000.10101000.00000001.00001010');
		expect(toHex(a)).toBe('0xC0A8010A');
		expect(reversePointer(a)).toBe('10.1.168.192.in-addr.arpa');
		expect(reverseZone(ip('192.168.1.0'), 24)).toBe('1.168.192.in-addr.arpa');
		expect(reverseZone(ip('192.168.1.64'), 26)).toBe('1.168.192.in-addr.arpa');
		expect(reverseZone(ip('10.0.0.0'), 8)).toBe('10.in-addr.arpa');
		expect(reverseZone(0, 0)).toBe('in-addr.arpa');
	});

	it('clase histórica', () => {
		expect(ipv4Class(ip('10.0.0.1'))).toBe('A');
		expect(ipv4Class(ip('127.0.0.1'))).toBe('A');
		expect(ipv4Class(ip('128.0.0.1'))).toBe('B');
		expect(ipv4Class(ip('192.168.0.1'))).toBe('C');
		expect(ipv4Class(ip('224.0.0.1'))).toBe('D');
		expect(ipv4Class(ip('240.0.0.1'))).toBe('E');
	});
});

describe('utilidades', () => {
	it('prefijo mínimo para un número de hosts', () => {
		expect(prefixForHosts(1)).toBe(32);
		expect(prefixForHosts(2)).toBe(31);
		expect(prefixForHosts(3)).toBe(29);
		expect(prefixForHosts(50)).toBe(26);
		expect(prefixForHosts(254)).toBe(24);
		expect(prefixForHosts(255)).toBe(23);
		expect(prefixForHosts(2 ** 33)).toBeNull();
	});

	it('inclusión en una red', () => {
		expect(ipv4InNetwork(ip('192.168.1.200'), ip('192.168.1.0'), 24)).toBe(true);
		expect(ipv4InNetwork(ip('192.168.2.1'), ip('192.168.1.0'), 24)).toBe(false);
		expect(ipv4InNetwork(ip('8.8.8.8'), 0, 0)).toBe(true);
	});
});
