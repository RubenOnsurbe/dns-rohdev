/** Hallazgos de las comprobaciones, compartidos por correo, proveedores e informe. */

export type Severity = 'ok' | 'error' | 'warn' | 'info' | 'missing';

export interface Finding {
	severity: Severity;
	/** Qué se ha comprobado (SPF, DMARC, MX…). */
	area: string;
	message: string;
}

/** Orden por gravedad: primero errores, luego avisos. */
export const SEVERITY_ORDER: Record<Severity, number> = { error: 0, warn: 1, missing: 2, info: 3, ok: 4 };

export const bySeverity = (a: Finding, b: Finding) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];

export const finding = (severity: Severity, area: string, message: string): Finding => ({ severity, area, message });
