import { describe, expect, it } from 'vitest';
import { parseIpv4 } from './ipv4';
import { classifyIpv4 } from './ranges';

const kind = (s: string) => {
	const r = parseIpv4(s);
	if (!r.ok) throw new Error(r.error);
	return classifyIpv4(r.value).kind;
};

describe('classifyIpv4', () => {
	it.each([
		['10.1.2.3', 'privada'],
		['172.16.0.1', 'privada'],
		['172.31.255.255', 'privada'],
		['172.32.0.1', 'publica'],
		['192.168.50.1', 'privada'],
		['8.8.8.8', 'publica'],
		['127.0.0.1', 'loopback'],
		['169.254.10.1', 'link-local'],
		['100.64.0.1', 'cgnat'],
		['100.127.255.255', 'cgnat'],
		['100.128.0.1', 'publica'],
		['224.0.0.1', 'multicast'],
		['239.255.255.250', 'multicast'],
		['192.0.2.1', 'documentacion'],
		['198.51.100.1', 'documentacion'],
		['203.0.113.1', 'documentacion'],
		['0.0.0.0', 'reservada'],
		['240.0.0.1', 'reservada'],
		['198.18.0.1', 'reservada'],
		['255.255.255.255', 'broadcast'],
		['255.255.255.254', 'reservada'],
	])('%s es %s', (address, expected) => {
		expect(kind(address)).toBe(expected);
	});

	it('incluye el RFC', () => {
		const r = parseIpv4('10.0.0.1');
		if (!r.ok) throw new Error();
		expect(classifyIpv4(r.value)).toMatchObject({ range: '10.0.0.0/8', rfc: 'RFC 1918' });
	});
});
