/**
 * Pestaña Correo: se lanza con cada análisis de un dominio y, después, «Probar selectores»
 * repite solo DKIM con la misma sesión (las consultas repetidas se reutilizan).
 */
import { analyzeDkim, DEFAULT_SELECTORS, parseSelectors } from '../lib/dkim';
import { buildMailReport, runMailCheck } from '../lib/mail-check';
import { currentSession, registerTask } from './app';
import { byId } from './dom';
import { renderDkim, renderMail, showMailNotDomain } from './render-mail';
import { emitChange, state } from './state';

const runButton = byId<HTMLButtonElement>('dkim-run');
const custom = byId<HTMLInputElement>('dkim-custom');

document.querySelectorAll<HTMLButtonElement>('[data-selector]').forEach((b) =>
	b.addEventListener('click', () => b.setAttribute('aria-pressed', String(b.getAttribute('aria-pressed') !== 'true'))),
);

function selectedSelectors(): string[] {
	const chips = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-selector][aria-pressed="true"]')).map((b) => b.dataset.selector ?? '');
	return parseSelectors([...chips, custom?.value ?? ''].join(','));
}

registerTask(async (session, parsed) => {
	if (runButton) runButton.disabled = true;
	if (parsed.kind !== 'domain') {
		showMailNotDomain();
		return;
	}
	const selectors = selectedSelectors();
	const report = await runMailCheck(session.query, parsed.ascii, selectors.length ? selectors : DEFAULT_SELECTORS);
	if (session !== currentSession) return;
	state.mail = report;
	renderMail(report);
	if (runButton) runButton.disabled = false;
});

runButton?.addEventListener('click', async () => {
	const session = currentSession;
	const mail = state.mail;
	if (!session || !mail) return;
	const selectors = selectedSelectors();
	runButton.disabled = true;
	runButton.textContent = 'Probando…';
	try {
		const dkim = await analyzeDkim(session.query, mail.domain, selectors);
		if (session !== currentSession) return;
		const report = buildMailReport(mail.domain, mail.mx, mail.spf, mail.dmarc, dkim, mail.extras);
		state.mail = report;
		renderMail(report);
		emitChange();
	} finally {
		runButton.disabled = false;
		runButton.textContent = 'Probar selectores';
	}
});

custom?.addEventListener('keydown', (event) => {
	if (event.key === 'Enter') {
		event.preventDefault();
		runButton?.click();
	}
});
