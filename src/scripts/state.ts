/**
 * Resultados del análisis en curso, solo en memoria (para el informe exportado).
 * Nada se guarda en el navegador: al recargar, desaparece.
 */
import type { Resolver } from '../data/resolvers';
import type { ParsedInput } from '../lib/domain';
import type { RecordsReport } from '../lib/records';
import type { AnalysisState } from '../lib/report';

export const state: AnalysisState = {
	input: null,
	resolver: null,
	records: null,
	mail: null,
	providers: null,
	compare: null,
};

export function resetState(): void {
	state.input = null as ParsedInput | null;
	state.resolver = null as Resolver | null;
	state.records = null as RecordsReport | null;
	state.mail = null;
	state.providers = null;
	state.compare = null;
}

/** Aviso de que el estado ha cambiado (lo escucha la exportación). */
export const emitChange = () => document.dispatchEvent(new Event('dns:change'));
