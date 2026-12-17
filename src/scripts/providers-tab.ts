/** Pestaña Microsoft 365 / Google: se lanza con cada análisis de un dominio. */
import { runProviderChecks } from '../lib/providers-check';
import { currentSession, registerTask } from './app';
import { renderProviders, showProvidersNotDomain } from './render-providers';
import { state } from './state';

registerTask(async (session, parsed) => {
	if (parsed.kind !== 'domain') {
		showProvidersNotDomain();
		return;
	}
	const reports = await runProviderChecks(session.query, parsed.ascii);
	if (session !== currentSession) return;
	state.providers = reports;
	renderProviders(reports);
});
