/**
 * Claves de prueba generadas al vuelo con WebCrypto (sin red y sin claves reales).
 * Solo se usa la parte pública, en base64 DER, como en un registro DKIM.
 */
const toB64 = (buf: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(buf)));

export async function rsaPublicKeyB64(bits: number): Promise<string> {
	const pair = await crypto.subtle.generateKey(
		{ name: 'RSASSA-PKCS1-v1_5', modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
		true,
		['sign', 'verify'],
	);
	return toB64(await crypto.subtle.exportKey('spki', pair.publicKey));
}

export async function ed25519PublicKeyB64(): Promise<string> {
	const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
	// Clave en bruto: 32 bytes.
	return toB64(await crypto.subtle.exportKey('raw', pair.publicKey));
}
