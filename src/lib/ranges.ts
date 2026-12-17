/** Clasificación de direcciones según los rangos de uso especial de `data/reserved.ts`. */
import { RESERVED_IPV4, RESERVED_IPV6, type Ipv4Kind, type Ipv6Kind, type ReservedIpv4, type ReservedIpv6 } from '../data/reserved';
import { ipv4InNetwork, parseIpv4 } from './ipv4';
import { ipv6InNetwork, parseIpv6 } from './ipv6';

interface CompiledIpv4 extends ReservedIpv4 {
	network: number;
	prefix: number;
}

const COMPILED_IPV4: CompiledIpv4[] = RESERVED_IPV4.map((range) => {
	const [addr, prefix] = range.cidr.split('/');
	const parsed = parseIpv4(addr);
	if (!parsed.ok) throw new Error(`Rango reservado mal escrito: ${range.cidr}`);
	return { ...range, network: parsed.value, prefix: Number(prefix) };
});

export interface Ipv4Classification {
	kind: Ipv4Kind;
	name: string;
	/** Rango y RFC que la clasifican; `null` si es pública. */
	range: string | null;
	rfc: string | null;
}

/** Tipo de una dirección IPv4: gana el rango reservado más específico. */
export function classifyIpv4(address: number): Ipv4Classification {
	let best: CompiledIpv4 | null = null;
	for (const range of COMPILED_IPV4) {
		if (ipv4InNetwork(address, range.network, range.prefix) && (!best || range.prefix > best.prefix)) {
			best = range;
		}
	}
	if (!best) return { kind: 'publica', name: 'Pública', range: null, rfc: null };
	return { kind: best.kind, name: best.name, range: best.cidr, rfc: best.rfc };
}

interface CompiledIpv6 extends ReservedIpv6 {
	network: bigint;
	prefix: number;
}

const COMPILED_IPV6: CompiledIpv6[] = RESERVED_IPV6.map((range) => {
	const [addr, prefix] = range.cidr.split('/');
	const parsed = parseIpv6(addr);
	if (!parsed.ok) throw new Error(`Rango reservado mal escrito: ${range.cidr}`);
	return { ...range, network: parsed.value, prefix: Number(prefix) };
});

export interface Ipv6Classification {
	kind: Ipv6Kind;
	name: string;
	range: string | null;
	rfc: string | null;
}

/** Tipo de una dirección IPv6: gana el rango más específico; fuera de todos, reservada por el IETF. */
export function classifyIpv6(address: bigint): Ipv6Classification {
	let best: CompiledIpv6 | null = null;
	for (const range of COMPILED_IPV6) {
		if (ipv6InNetwork(address, range.network, range.prefix) && (!best || range.prefix > best.prefix)) {
			best = range;
		}
	}
	if (!best) return { kind: 'reservada', name: 'Reservada por el IETF', range: null, rfc: 'RFC 4291' };
	return { kind: best.kind, name: best.name, range: best.cidr, rfc: best.rfc };
}
