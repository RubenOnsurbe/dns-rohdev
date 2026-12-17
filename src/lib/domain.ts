/**
 * Lectura de lo que escribe el usuario: dominio, URL, correo o IP.
 *
 * Funciones puras: no hacen consultas. Antes de consultar nada, `checkName` decide si
 * el nombre parece interno (se bloquea o se pide confirmación).
 */
import { BLOCKED_SUFFIXES, CONFIRM_SUFFIXES } from '../data/internal-tlds';
import { parseIpv4, reversePointer } from './ipv4';
import { parseIpv6, reversePointer6 } from './ipv6';
import { classifyIpv4, classifyIpv6 } from './ranges';
import { fail, ok, type Result } from './result';

export type NameCheck =
	| { action: 'ok' }
	| { action: 'block'; reason: string }
	| { action: 'confirm'; reason: string };

export interface DomainInput {
	kind: 'domain';
	/** Nombre en ASCII (punycode), en minúsculas y sin punto final: es lo que se consulta. */
	ascii: string;
	/** Forma Unicode, para mostrar (igual que `ascii` si no hay etiquetas xn--). */
	unicode: string;
	/** Si se ha sacado de una URL o de un correo, qué se ha hecho. */
	extracted: string | null;
	check: NameCheck;
}

export interface IpInput {
	kind: 'ip';
	version: 4 | 6;
	/** IP tal como se escribió (normalizada). */
	ip: string;
	/** Nombre que se consulta: x.x.x.x.in-addr.arpa o ….ip6.arpa. */
	ptrName: string;
	check: NameCheck;
}

export type ParsedInput = DomainInput | IpInput;

// ---------- Punycode (RFC 3492) ----------

/** Decodifica una etiqueta punycode. Copiada de mailheader-rohdev (alerts.ts). */
export function punycodeDecode(label: string): string | null {
	if (!/^xn--/i.test(label)) return label;
	const input = label.slice(4).toLowerCase();
	const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
	let n = 128, i = 0, bias = 72;
	const basicEnd = input.lastIndexOf('-');
	const output: number[] = [];
	for (let j = 0; j < Math.max(basicEnd, 0); j++) output.push(input.charCodeAt(j));
	const digit = (c: number) => (c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : base);
	const adapt = (delta: number, numPoints: number, first: boolean) => {
		delta = first ? Math.floor(delta / damp) : delta >> 1;
		delta += Math.floor(delta / numPoints);
		let k = 0;
		while (delta > ((base - tMin) * tMax) >> 1) {
			delta = Math.floor(delta / (base - tMin));
			k += base;
		}
		return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
	};
	for (let pos = basicEnd > 0 ? basicEnd + 1 : 0; pos < input.length; ) {
		const oldi = i;
		let w = 1;
		for (let k = base; ; k += base) {
			if (pos >= input.length) return null;
			const d = digit(input.charCodeAt(pos++));
			if (d >= base) return null;
			i += d * w;
			const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
			if (d < t) break;
			w *= base - t;
			if (w > 1e9) return null;
		}
		bias = adapt(i - oldi, output.length + 1, oldi === 0);
		n += Math.floor(i / (output.length + 1));
		i %= output.length + 1;
		if (n > 0x10ffff) return null;
		output.splice(i, 0, n);
		i++;
	}
	return String.fromCodePoint(...output);
}

/** Nombre con las etiquetas punycode decodificadas. */
export const toUnicode = (name: string) => name.split('.').map((l) => punycodeDecode(l) ?? l).join('.');

/**
 * Pasa un nombre internacional a ASCII (punycode) con el IDNA del navegador (URL de WHATWG).
 * Solo se usa si hay caracteres no ASCII: así URL no reinterpreta nombres como «1.2.3» como IPs.
 */
export function toAscii(name: string): Result<string> {
	// eslint-disable-next-line no-control-regex
	if (/^[\x00-\x7f]*$/.test(name)) return ok(name.toLowerCase());
	try {
		const host = new URL(`http://${name}/`).hostname;
		if (!host || /[^\x21-\x7e]/.test(host)) return fail('El nombre tiene caracteres que no se pueden usar en un dominio.');
		return ok(host.toLowerCase());
	} catch {
		return fail('El nombre tiene caracteres que no se pueden usar en un dominio.');
	}
}

// ---------- Validación ----------

/** Valida un nombre ASCII: etiquetas de 1 a 63 caracteres y 253 en total. Admite «_» (_dmarc, _domainkey…). */
export function validateName(ascii: string): Result<string> {
	if (!ascii) return fail('Escribe un dominio, una URL, un correo o una IP.');
	if (ascii.length > 253) return fail('El nombre es demasiado largo: un dominio tiene como mucho 253 caracteres.');
	const labels = ascii.split('.');
	for (const label of labels) {
		if (!label) return fail('Hay dos puntos seguidos o un punto al principio.');
		if (label.length > 63) return fail(`La parte «${label.slice(0, 20)}…» es demasiado larga: cada parte tiene como mucho 63 caracteres.`);
		if (!/^[a-z0-9_-]+$/.test(label)) return fail(`«${label}» tiene caracteres que no se pueden usar en un dominio.`);
		if (!label.startsWith('_') && (label.startsWith('-') || label.endsWith('-'))) {
			return fail(`«${label}» no puede empezar ni acabar con guion.`);
		}
	}
	if (labels.length > 1 && /^\d+$/.test(labels[labels.length - 1])) return fail('El final de un dominio no puede ser solo números.');
	return ok(ascii);
}

// ---------- Nombres internos ----------

const endsWith = (name: string, suffix: string) => name === suffix || name.endsWith(`.${suffix}`);

/** Decide si un nombre se puede enviar a un resolutor público. */
export function checkName(ascii: string, resolverName = 'el resolutor'): NameCheck {
	const name = ascii.toLowerCase().replace(/\.$/, '');
	if (!name.includes('.')) {
		return {
			action: 'block',
			reason: `«${name}» es un nombre de una sola parte, como los de los equipos de una red interna. No existe en el DNS público y no lo enviamos a ${resolverName}.`,
		};
	}
	for (const { suffix, reason } of BLOCKED_SUFFIXES) {
		if (endsWith(name, suffix)) return { action: 'block', reason: `${reason} No lo enviamos a ${resolverName}.` };
	}
	const reverse = reverseNameToIp(name);
	if (reverse) {
		const ipCheck = checkIp(reverse.version, reverse.ip);
		if (ipCheck.action !== 'ok') return ipCheck;
	}
	for (const suffix of CONFIRM_SUFFIXES) {
		if (endsWith(name, suffix)) {
			return {
				action: 'confirm',
				reason: `Este nombre parece de una red interna (.${suffix}). Si lo consultas, se enviará a ${resolverName}. ¿Continuar?`,
			};
		}
	}
	return { action: 'ok' };
}

/** IPs privadas o especiales: su PTR solo existe en un DNS interno, así que no se consulta. */
export function checkIp(version: 4 | 6, ip: string): NameCheck {
	if (version === 4) {
		const parsed = parseIpv4(ip);
		if (!parsed.ok) return { action: 'ok' };
		const c = classifyIpv4(parsed.value);
		if (c.kind === 'publica') return { action: 'ok' };
		return {
			action: 'block',
			reason: `${ip} es una IP ${c.name.toLowerCase()} (${c.range}, ${c.rfc}). Su PTR solo existe en el DNS de tu red, así que no la enviamos a un resolutor público.`,
		};
	}
	const parsed = parseIpv6(ip);
	if (!parsed.ok) return { action: 'ok' };
	const c = classifyIpv6(parsed.value);
	if (c.kind === 'global') return { action: 'ok' };
	return {
		action: 'block',
		reason: `${ip} es una IP de tipo «${c.name}»${c.range ? ` (${c.range})` : ''}. Su PTR no está en el DNS público, así que no la enviamos a un resolutor público.`,
	};
}

/** «4.3.2.1.in-addr.arpa» → 1.2.3.4. Para no colar un PTR privado escribiendo el nombre a mano. */
export function reverseNameToIp(name: string): { version: 4 | 6; ip: string } | null {
	const v4 = /^((?:\d{1,3}\.){4})in-addr\.arpa$/.exec(name);
	if (v4) return { version: 4, ip: v4[1].slice(0, -1).split('.').reverse().join('.') };
	const v6 = /^((?:[0-9a-f]\.){32})ip6\.arpa$/.exec(name);
	if (v6) {
		const hex = v6[1].replace(/\./g, '').split('').reverse().join('');
		return { version: 6, ip: hex.match(/.{4}/g)!.join(':') };
	}
	return null;
}

// ---------- Entrada del usuario ----------

/**
 * Lee lo que escribe el usuario y devuelve el nombre que se consultaría.
 * Acepta dominio, URL, correo (se queda con el dominio) o IP (consulta inversa PTR).
 */
export function parseInput(raw: string, resolverName = 'el resolutor'): Result<ParsedInput> {
	let text = raw.trim();
	if (!text) return fail('Escribe un dominio, una URL, un correo o una IP.');
	if (text.length > 2048) return fail('El texto es demasiado largo.');
	let extracted: string | null = null;

	// URL con esquema: https://www.example.com/x → www.example.com
	if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
		try {
			const url = new URL(text);
			if (!url.hostname) return fail('No hemos encontrado un dominio en esa URL.');
			extracted = `Hemos sacado el dominio de la URL: ${url.hostname.replace(/^\[|\]$/g, '')}`;
			text = url.hostname.replace(/^\[|\]$/g, '');
		} catch {
			return fail('Esa URL no es válida.');
		}
	} else if (/^mailto:/i.test(text) || text.includes('@')) {
		// Correo: ana@example.com → example.com
		const address = text.replace(/^mailto:/i, '').replace(/^.*<|>.*$/g, '').split('?')[0];
		const domain = address.slice(address.lastIndexOf('@') + 1).trim();
		if (!domain) return fail('No hemos encontrado el dominio después de la @.');
		extracted = `Hemos sacado el dominio del correo: ${domain}`;
		text = domain;
	} else if (/[/?#]/.test(text) && !text.includes(':')) {
		// Sin esquema: www.example.com/ruta → www.example.com
		const host = text.split(/[/?#]/)[0];
		extracted = `Hemos quitado la ruta y nos quedamos con: ${host}`;
		text = host;
	}

	if (/\s/.test(text)) return fail('El nombre no puede tener espacios.');

	// IP entre corchetes ([2001:db8::1]) o IP con puerto (192.0.2.1:443)
	const unbracketed = text.replace(/^\[(.*)\](?::\d+)?$/, '$1');
	const v4 = parseIpv4(unbracketed.replace(/:\d+$/, ''));
	if (v4.ok && /^[\d.]+(:\d+)?$/.test(unbracketed)) {
		const ip = unbracketed.replace(/:\d+$/, '');
		return ok({ kind: 'ip', version: 4, ip, ptrName: reversePointer(v4.value), check: checkIp(4, ip) });
	}
	if (unbracketed.includes(':')) {
		const v6 = parseIpv6(unbracketed);
		if (v6.ok) return ok({ kind: 'ip', version: 6, ip: unbracketed.toLowerCase(), ptrName: reversePointer6(v6.value), check: checkIp(6, unbracketed) });
		// dominio:puerto
		if (/^[^:]+:\d+$/.test(unbracketed)) text = unbracketed.replace(/:\d+$/, '');
		else return fail('Eso no es ni un dominio ni una IP válida.');
	}

	const withoutDot = text.replace(/\.$/, '');
	const ascii = toAscii(withoutDot);
	if (!ascii.ok) return ascii;
	const valid = validateName(ascii.value);
	if (!valid.ok) return valid;
	return ok({
		kind: 'domain',
		ascii: ascii.value,
		unicode: toUnicode(ascii.value),
		extracted,
		check: checkName(ascii.value, resolverName),
	});
}

/** Nombre que se consulta para una entrada ya leída. */
export const queryName = (input: ParsedInput) => (input.kind === 'ip' ? input.ptrName : input.ascii);
