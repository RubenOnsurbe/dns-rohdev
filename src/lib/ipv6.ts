/**
 * Cálculos IPv6 con BigInt (nunca con Number: 128 bits no caben en un double).
 * Formato de salida según RFC 5952.
 */
import { formatIpv4, parseIpv4 } from './ipv4';
import { fail, ok, type Result } from './result';

export const IPV6_BITS = 128n;
export const IPV6_MAX = (1n << 128n) - 1n;

/** Lee una IPv6 (con o sin `::`, con IPv4 incrustada al final). Validación estricta. */
export function parseIpv6(input: string): Result<bigint> {
	const text = input.trim();
	if (text === '') return fail('Escribe una dirección IPv6.');
	if (text.includes('%')) {
		return fail('Quita la zona («%eth0»): indica la interfaz de tu equipo y no forma parte de la dirección.');
	}
	if (!/^[0-9a-fA-F:.]+$/.test(text)) {
		const bad = text.match(/[^0-9a-fA-F:.]/)?.[0];
		return fail(`El carácter «${bad}» no es válido en una IPv6: solo se admiten dígitos hexadecimales (0-9, a-f) y «:».`);
	}
	const doubles = text.split('::').length - 1;
	if (doubles > 1) return fail('Solo puede haber un «::» en una dirección IPv6.');
	if (text.includes(':::')) return fail('«:::» no es válido: usa «::» para abreviar los ceros.');

	// IPv4 incrustada en los últimos 32 bits (::ffff:192.0.2.1).
	let tail: number[] = [];
	let body = text;
	if (text.includes('.')) {
		const lastColon = text.lastIndexOf(':');
		const v4 = parseIpv4(text.slice(lastColon + 1));
		if (!v4.ok) return fail(`La IPv4 incrustada no es válida. ${v4.error}`);
		tail = [v4.value >>> 16, v4.value & 0xffff];
		body = text.slice(0, lastColon + 1);
		// «::1.2.3.4» deja «::»; «64:ff9b::1.2.3.4» deja «64:ff9b::»; «::ffff:1.2.3.4» deja «::ffff:».
		if (body.endsWith(':') && !body.endsWith('::')) body = body.slice(0, -1);
	}

	const parseGroups = (part: string): Result<number[]> => {
		if (part === '') return ok([]);
		const groups: number[] = [];
		for (const g of part.split(':')) {
			if (g === '') return fail('Falta un grupo entre dos «:».');
			if (g.length > 4) return fail(`El grupo «${g}» tiene más de 4 dígitos hexadecimales.`);
			if (g.includes('.')) return fail('La IPv4 incrustada solo puede ir al final.');
			groups.push(parseInt(g, 16));
		}
		return ok(groups);
	};

	let groups: number[];
	const maxGroups = 8 - tail.length;
	if (doubles === 1) {
		const [left, right] = body.split('::');
		const l = parseGroups(left);
		if (!l.ok) return l;
		const r = parseGroups(right);
		if (!r.ok) return r;
		const missing = maxGroups - l.value.length - r.value.length;
		if (missing < 1) return fail('Sobran grupos: con «::» la dirección tiene que ocupar menos de 8 grupos.');
		groups = [...l.value, ...Array<number>(missing).fill(0), ...r.value];
	} else {
		const all = parseGroups(body);
		if (!all.ok) return all;
		if (all.value.length !== maxGroups) {
			return fail(`Una IPv6 tiene 8 grupos y has escrito ${all.value.length + tail.length}. Usa «::» para abreviar los ceros.`);
		}
		groups = all.value;
	}

	let value = 0n;
	for (const g of [...groups, ...tail]) value = (value << 16n) | BigInt(g);
	return ok(value);
}

/** Los 8 grupos de 16 bits. */
export function toGroups(value: bigint): number[] {
	return Array.from({ length: 8 }, (_, i) => Number((value >> BigInt((7 - i) * 16)) & 0xffffn));
}

/** Forma expandida: 8 grupos de 4 dígitos. */
export function expandIpv6(value: bigint): string {
	return toGroups(value)
		.map((g) => g.toString(16).padStart(4, '0'))
		.join(':');
}

/**
 * Forma comprimida según RFC 5952: minúsculas, sin ceros a la izquierda y «::» en la
 * secuencia de ceros más larga (de al menos 2 grupos; si empatan, la primera).
 * Las IPv4 mapeadas (::ffff:0:0/96) se escriben con la IPv4 al final.
 */
export function formatIpv6(value: bigint): string {
	if (value >> 32n === 0xffffn) {
		return '::ffff:' + formatIpv4(Number(value & 0xffffffffn));
	}
	const groups = toGroups(value);
	let bestStart = -1;
	let bestLen = 0;
	for (let i = 0; i < 8; ) {
		if (groups[i] !== 0) {
			i += 1;
			continue;
		}
		let j = i;
		while (j < 8 && groups[j] === 0) j += 1;
		if (j - i > bestLen) {
			bestStart = i;
			bestLen = j - i;
		}
		i = j;
	}
	const hex = groups.map((g) => g.toString(16));
	if (bestLen < 2) return hex.join(':');
	const left = hex.slice(0, bestStart).join(':');
	const right = hex.slice(bestStart + bestLen).join(':');
	return `${left}::${right}`;
}

export function prefixToMask6(prefix: number): bigint {
	if (prefix <= 0) return 0n;
	return (IPV6_MAX >> BigInt(128 - prefix)) << BigInt(128 - prefix);
}

export interface Ipv6Network {
	address: bigint;
	prefix: number;
	network: bigint;
	last: bigint;
	/** Número de direcciones: 2^(128 − prefijo). */
	total: bigint;
}

export function calcIpv6(address: bigint, prefix: number): Ipv6Network {
	const mask = prefixToMask6(prefix);
	const network = address & mask;
	const last = network | (IPV6_MAX ^ mask);
	return { address, prefix, network, last, total: 1n << BigInt(128 - prefix) };
}

export function ipv6InNetwork(address: bigint, network: bigint, prefix: number): boolean {
	const mask = prefixToMask6(prefix);
	return (address & mask) === (network & mask);
}

const SUPERSCRIPT = '⁰¹²³⁴⁵⁶⁷⁸⁹';
/** «2⁶⁴» */
export const powerOfTwo = (exp: number) => '2' + String(exp).replace(/\d/g, (d) => SUPERSCRIPT[Number(d)]);

/** Número de direcciones legible: exacto si es pequeño, en potencia de 2 si es enorme. */
export function formatAddressCount(prefix: number): string {
	const bits = 128 - prefix;
	const total = 1n << BigInt(bits);
	if (bits <= 32) return total.toLocaleString('es-ES');
	return `${powerOfTwo(bits)} (${total.toLocaleString('es-ES')})`;
}

/** Nombre PTR: nibbles al revés en ip6.arpa. */
export function reversePointer6(address: bigint): string {
	const nibbles = address.toString(16).padStart(32, '0').split('').reverse();
	return [...nibbles, 'ip6', 'arpa'].join('.');
}

/** Zona inversa de la red: se redondea el prefijo hacia abajo al nibble (4 bits). */
export function reverseZone6(network: bigint, prefix: number): string {
	const count = Math.floor(prefix / 4);
	const nibbles = network.toString(16).padStart(32, '0').slice(0, count).split('').reverse();
	return [...nibbles, 'ip6', 'arpa'].join('.');
}
