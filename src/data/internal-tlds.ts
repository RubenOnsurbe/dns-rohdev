/**
 * Nombres que parecen de una red interna.
 *
 * Un nombre interno no debe acabar en un resolutor público sin que el usuario lo sepa:
 * revela cómo se llaman los equipos y servicios de una organización.
 *
 * - BLOCKED: reservados para uso local o de pruebas (RFC 6761, RFC 6762, RFC 8375,
 *   y `.internal`, reservado por ICANN en 2024). Nunca existen en el DNS público.
 * - CONFIRM: no están reservados, pero se usan mucho en redes internas. Se pide confirmación.
 */

export const BLOCKED_SUFFIXES: readonly { suffix: string; reason: string }[] = [
	{ suffix: 'local', reason: '.local es para mDNS en la red local (RFC 6762). No existe en el DNS público.' },
	{ suffix: 'localhost', reason: '.localhost siempre apunta a tu propio equipo (RFC 6761). No existe en el DNS público.' },
	{ suffix: 'internal', reason: '.internal está reservado para redes privadas. No existe en el DNS público.' },
	{ suffix: 'home.arpa', reason: '.home.arpa es para redes domésticas (RFC 8375). No existe en el DNS público.' },
	{ suffix: 'test', reason: '.test está reservado para pruebas (RFC 6761). No existe en el DNS público.' },
	{ suffix: 'invalid', reason: '.invalid está reservado para nombres no válidos (RFC 6761). No existe en el DNS público.' },
	{ suffix: 'example', reason: '.example está reservado para documentación (RFC 6761). Prueba con example.com.' },
	{ suffix: 'onion', reason: '.onion solo funciona dentro de Tor (RFC 7686). No existe en el DNS público.' },
];

export const CONFIRM_SUFFIXES: readonly string[] = [
	'lan',
	'corp',
	'home',
	'intranet',
	'private',
	'priv',
	'localdomain',
	'domain',
	'mshome',
	'workgroup',
];
