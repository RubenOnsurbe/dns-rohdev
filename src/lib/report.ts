/** Informe del análisis en Markdown. */
import type { Resolver } from '../data/resolvers';
import type { ParsedInput } from './domain';
import type { MailReport } from './mail-check';
import type { ProviderReport } from './providers-check';
import type { RecordsReport } from './records';

export interface AnalysisState {
	input: ParsedInput | null;
	resolver: Resolver | null;
	records: RecordsReport | null;
	mail: MailReport | null;
	providers: ProviderReport[] | null;
	compare: unknown;
}
