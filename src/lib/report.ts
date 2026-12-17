/** Informe del análisis en Markdown. */
import type { Resolver } from '../data/resolvers';
import type { ParsedInput } from './domain';
import type { RecordsReport } from './records';

export interface AnalysisState {
	input: ParsedInput | null;
	resolver: Resolver | null;
	records: RecordsReport | null;
	mail: unknown;
	providers: unknown;
	compare: unknown;
}
