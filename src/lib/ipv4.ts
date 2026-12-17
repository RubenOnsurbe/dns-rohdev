/**
 * Cálculos IPv4 con enteros sin signo de 32 bits.
 *
 * Los operadores de bits de JavaScript trabajan con enteros con signo de 32 bits:
 * cada resultado se normaliza con `>>> 0` para volver al rango 0 – 4 294 967 295.
 */
import { fail, ok, type Result } from './result';

export const IPV4_MAX = 0xffffffff;

/** Convierte una IPv4 en notación decimal con puntos a entero sin signo (validación estricta). */
export function parseIpv4(input: string): Result<number> {
	const text = input.trim();
	if (text === '') return fail('Escribe una dirección IPv4.');
	const parts = text.split('.');
	if (parts.length !== 4) {
		return fail(`Una IPv4 tiene 4 octetos separados por puntos y has escrito ${parts.length}.`);
	}
	let value = 0;
	for (const part of parts) {
		if (part === '') return fail('Falta un octeto entre dos puntos.');
		if (!/^\d+$/.test(part)) return fail(`El octeto «${part}» no es un número.`);
		if (part.length > 1 && part.startsWith('0')) {
			return fail(`El octeto «${part}» tiene ceros a la izquierda: escribe ${Number(part)}.`);
		}
		const octet = Number(part);
		if (octet > 255) return fail(`El octeto ${part} no es válido: el máximo es 255.`);
		value = value * 256 + octet;
	}
	return ok(value);
}

/** Entero sin signo → «a.b.c.d». */
export function formatIpv4(value: number): string {
	return [value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join('.');
}

/** Máscara de un prefijo (0–32) como entero sin signo. */
export function prefixToMask(prefix: number): number {
	if (prefix <= 0) return 0;
	return (IPV4_MAX << (32 - prefix)) >>> 0;
}

/** Wildcard (máscara inversa) de un prefijo. */
export function prefixToWildcard(prefix: number): number {
	return ~prefixToMask(prefix) >>> 0;
}

function popcount(value: number): number {
	let n = value >>> 0;
	let count = 0;
	while (n) {
		n &= n - 1;
		count += 1;
	}
	return count;
}

/** Prefijo de una máscara; `null` si la máscara no es contigua. */
export function maskToPrefix(mask: number): number | null {
	const inverse = ~mask >>> 0;
	// Una wildcard válida es 0…01…1: sumarle 1 no comparte bits con ella.
	if ((inverse & ((inverse + 1) >>> 0)) !== 0) return null;
	return 32 - popcount(inverse);
}

/** Prefijo de una wildcard; `null` si no es contigua. */
export function wildcardToPrefix(wildcard: number): number | null {
	return maskToPrefix(~wildcard >>> 0);
}

/** Valida un prefijo escrito como texto («24», sin barra). */
export function parsePrefix(input: string, max = 32): Result<number> {
	const text = input.trim();
	if (text === '') return fail('Falta el prefijo después de la barra.');
	if (!/^\d+$/.test(text)) return fail(`El prefijo «${text}» no es un número.`);
	if (text.length > 1 && text.startsWith('0')) {
		return fail(`El prefijo «${text}» tiene ceros a la izquierda: escribe ${Number(text)}.`);
	}
	const prefix = Number(text);
	if (prefix > max) return fail(`El prefijo /${prefix} no es válido: el máximo es ${max}.`);
	return ok(prefix);
}

/** Valida una máscara en notación con puntos y devuelve su prefijo. */
export function parseMask(input: string): Result<number> {
	const parsed = parseIpv4(input);
	if (!parsed.ok) return fail(`Máscara no válida. ${parsed.error}`);
	const prefix = maskToPrefix(parsed.value);
	if (prefix === null) {
		return fail(`La máscara ${input.trim()} no es contigua: los bits a 1 tienen que ir todos seguidos a la izquierda.`);
	}
	return ok(prefix);
}

export type Ipv4Class = 'A' | 'B' | 'C' | 'D' | 'E';

/** Clase histórica (anterior a CIDR). Solo informativa. */
export function ipv4Class(address: number): Ipv4Class {
	const first = address >>> 24;
	if (first < 128) return 'A';
	if (first < 192) return 'B';
	if (first < 224) return 'C';
	if (first < 240) return 'D';
	return 'E';
}

/** «11000000.10101000.00000001.00001010» */
export function toBinary(value: number): string {
	const bits = (value >>> 0).toString(2).padStart(32, '0');
	return [0, 8, 16, 24].map((i) => bits.slice(i, i + 8)).join('.');
}

/** «0xC0A8010A» */
export function toHex(value: number): string {
	return '0x' + (value >>> 0).toString(16).toUpperCase().padStart(8, '0');
}

/** Nombre PTR de una dirección: «10.1.168.192.in-addr.arpa». */
export function reversePointer(address: number): string {
	return formatIpv4(address).split('.').reverse().join('.') + '.in-addr.arpa';
}

/**
 * Zona inversa que contiene la red: se redondea el prefijo hacia abajo al octeto
 * completo (/26 → zona de /24). Para prefijos que no son múltiplo de 8, la delegación
 * sin clase (RFC 2317) depende de cada proveedor, así que no se inventa.
 */
export function reverseZone(network: number, prefix: number): string {
	const octets = Math.floor(prefix / 8);
	const parts = formatIpv4(network).split('.').slice(0, octets).reverse();
	return [...parts, 'in-addr', 'arpa'].join('.');
}

export interface Ipv4Network {
	address: number;
	prefix: number;
	mask: number;
	wildcard: number;
	network: number;
	broadcast: number;
	firstUsable: number;
	lastUsable: number;
	/** Hosts utilizables: total − 2, salvo /31 (2, RFC 3021) y /32 (1). */
	usableHosts: number;
	totalAddresses: number;
}

/** Calcula la red de una dirección con su prefijo. */
export function calcIpv4(address: number, prefix: number): Ipv4Network {
	const mask = prefixToMask(prefix);
	const wildcard = ~mask >>> 0;
	const network = (address & mask) >>> 0;
	const broadcast = (network | wildcard) >>> 0;
	const totalAddresses = 2 ** (32 - prefix);

	let firstUsable: number;
	let lastUsable: number;
	let usableHosts: number;
	if (prefix === 32) {
		firstUsable = lastUsable = network;
		usableHosts = 1;
	} else if (prefix === 31) {
		// Enlace punto a punto: las dos direcciones son utilizables (RFC 3021).
		firstUsable = network;
		lastUsable = broadcast;
		usableHosts = 2;
	} else {
		firstUsable = network + 1;
		lastUsable = broadcast - 1;
		usableHosts = totalAddresses - 2;
	}

	return {
		address: address >>> 0,
		prefix,
		mask,
		wildcard,
		network,
		broadcast,
		firstUsable,
		lastUsable,
		usableHosts,
		totalAddresses,
	};
}

/** Hosts utilizables de un prefijo. */
export function usableHostsForPrefix(prefix: number): number {
	if (prefix === 32) return 1;
	if (prefix === 31) return 2;
	return 2 ** (32 - prefix) - 2;
}

/** Prefijo más largo (red más pequeña) que da al menos `hosts` hosts utilizables. */
export function prefixForHosts(hosts: number): number | null {
	for (let prefix = 32; prefix >= 0; prefix -= 1) {
		if (usableHostsForPrefix(prefix) >= hosts) return prefix;
	}
	return null;
}

/** ¿Está la dirección dentro de la red? */
export function ipv4InNetwork(address: number, network: number, prefix: number): boolean {
	const mask = prefixToMask(prefix);
	return ((address & mask) >>> 0) === ((network & mask) >>> 0);
}
