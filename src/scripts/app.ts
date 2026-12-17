/**
 * Controlador de la página: buscador, resolutor, tipos, confirmación de nombres internos,
 * análisis y aviso de cambio de resolutor.
 *
 * - No se consulta nada mientras se escribe: solo al pulsar «Consultar» o Intro.
 * - Cada análisis crea una sesión nueva: la caché de la anterior se descarta.
 * - Nunca se cambia de resolutor sin que el usuario lo pida.
 * - Nada se guarda en el navegador ni se escribe en la URL.
 */
import { DEFAULT_RESOLVER, getResolver, otherResolver, RESOLVERS, type ResolverId } from '../data/resolvers';
import { parseInput, queryName, type ParsedInput } from '../lib/domain';
import { createSession, DEFAULT_QUERY_LIMIT, type DnsSession, type RecordType } from '../lib/doh';
import { DEFAULT_TYPES, lookupRecords } from '../lib/records';
import { byId, setFieldError } from './dom';
import { browserFetch } from './network';
import { logEvent, logNote, resetLog, setCounter } from './query-log';
import { clearRecords, renderRecords } from './render-records';
import { readSharedValue, copyShareLink } from './share';
import { state, resetState, emitChange } from './state';

const input = byId<HTMLInputElement>('domain-input')!;
const form = byId<HTMLFormElement>('search-form')!;
const errorEl = byId('domain-error');
const extractedEl = byId('domain-extracted');
const confirmBox = byId('confirm-box');
const confirmText = byId('confirm-text');
const heroCmd = byId('hero-cmd');
const signal = byId('results-signal');
const resultsSection = byId('resultados');
const fallback = byId('resolver-fallback');
const shareButton = byId<HTMLButtonElement>('share-link');
const submit = byId<HTMLButtonElement>('search-submit');

let resolverId: ResolverId = DEFAULT_RESOLVER;
let running = false;
let pendingConfirm: ParsedInput | null = null;
/** Último valor consultado (para «Copiar enlace»). */
let lastQueried: string | null = null;

// ---------- Resolutor y tipos ----------

function setResolver(id: ResolverId): void {
	resolverId = id;
	document.querySelectorAll<HTMLButtonElement>('[data-resolver]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.resolver === id)));
	const name = getResolver(id).name;
	const privacy = byId('privacy-resolver');
	if (privacy) privacy.textContent = name;
}

document.querySelectorAll<HTMLButtonElement>('[data-resolver]').forEach((b) =>
	b.addEventListener('click', () => {
		const id = b.dataset.resolver as ResolverId;
		if (RESOLVERS.some((r) => r.id === id)) setResolver(id);
	}),
);

document.querySelectorAll<HTMLButtonElement>('[data-type]').forEach((b) =>
	b.addEventListener('click', () => b.setAttribute('aria-pressed', String(b.getAttribute('aria-pressed') !== 'true'))),
);

function selectedTypes(): RecordType[] {
	const types = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-type][aria-pressed="true"]')).map((b) => b.dataset.type as RecordType);
	return types.length ? types : [...DEFAULT_TYPES];
}

// ---------- Microtexto del hero ----------

function updateHeroCmd(): void {
	if (!heroCmd) return;
	const value = input.value.trim().split(/\s+/)[0]?.slice(0, 80) || 'example.com';
	heroCmd.textContent = `$ dig ${value} ANY`;
}
input.addEventListener('input', () => {
	updateHeroCmd();
	setFieldError(input, errorEl, null);
	hideConfirm();
});

// ---------- Confirmación de nombres internos ----------

function showConfirm(parsed: ParsedInput, reason: string): void {
	pendingConfirm = parsed;
	if (confirmText) confirmText.textContent = reason;
	if (confirmBox) confirmBox.hidden = false;
	byId('confirm-yes')?.focus();
}

function hideConfirm(): void {
	pendingConfirm = null;
	if (confirmBox) confirmBox.hidden = true;
}

byId('confirm-yes')?.addEventListener('click', () => {
	const parsed = pendingConfirm;
	hideConfirm();
	if (parsed) void run(parsed);
});
byId('confirm-no')?.addEventListener('click', () => {
	hideConfirm();
	input.focus();
});

// ---------- Análisis ----------

function setSignal(text: string): void {
	if (signal) signal.textContent = text;
}

function showResults(show: boolean): void {
	document.querySelectorAll<HTMLElement>('#resultados [data-empty]').forEach((el) => (el.hidden = show));
	document.querySelectorAll<HTMLElement>('#resultados [data-results]').forEach((el) => (el.hidden = !show));
}

form.addEventListener('submit', (event) => {
	event.preventDefault();
	if (running) return;
	hideConfirm();
	const resolver = getResolver(resolverId);
	const parsed = parseInput(input.value, resolver.name);
	if (extractedEl) {
		extractedEl.hidden = !(parsed.ok && parsed.value.kind === 'domain' && parsed.value.extracted);
		extractedEl.textContent = parsed.ok && parsed.value.kind === 'domain' ? (parsed.value.extracted ?? '') : '';
	}
	if (!parsed.ok) {
		setFieldError(input, errorEl, parsed.error);
		return;
	}
	setFieldError(input, errorEl, null);
	const check = parsed.value.check;
	if (check.action === 'block') {
		setFieldError(input, errorEl, check.reason);
		return;
	}
	if (check.action === 'confirm') {
		showConfirm(parsed.value, check.reason);
		return;
	}
	void run(parsed.value);
});

/** Tareas extra de cada análisis (correo, proveedores): se registran desde otros módulos. */
type Task = (session: DnsSession, parsed: ParsedInput) => Promise<void>;
const tasks: Task[] = [];
export const registerTask = (task: Task) => tasks.push(task);

/** Sesión del análisis en curso (para las consultas que lanza el usuario después, como DKIM). */
export let currentSession: DnsSession | null = null;

async function run(parsed: ParsedInput): Promise<void> {
	running = true;
	if (submit) submit.disabled = true;
	resultsSection?.setAttribute('aria-busy', 'true');
	if (fallback) fallback.hidden = true;
	resetState();
	const resolver = getResolver(resolverId);
	const name = queryName(parsed);
	state.input = parsed;
	state.resolver = resolver;
	lastQueried = parsed.kind === 'ip' ? parsed.ip : parsed.ascii;
	if (shareButton) shareButton.disabled = false;

	const types: RecordType[] = parsed.kind === 'ip' ? ['PTR'] : selectedTypes();
	resetLog(`$ dig ${name} ${parsed.kind === 'ip' ? 'PTR' : 'ANY'} @${resolver.id}`, DEFAULT_QUERY_LIMIT);
	const session = createSession(browserFetch, resolver, {
		onEvent: (e) => {
			logEvent(e);
			setCounter(session.count, session.limit);
			if (e.phase === 'start') setSignal(`RESOLVIENDO · ${session.count} ${session.count === 1 ? 'CONSULTA' : 'CONSULTAS'}`);
		},
	});
	currentSession = session;
	setSignal('RESOLVIENDO');
	showResults(true);
	document.documentElement.classList.add('has-report');

	try {
		const recordsPromise = lookupRecords(session.query, name, types).then((report) => {
			state.records = report;
			renderRecords(parsed, report);
		});
		await Promise.all([recordsPromise, ...tasks.map((t) => t(session, parsed).catch(() => undefined))]);
	} catch {
		logNote('! Algo ha fallado al preparar el resultado.', 'fail');
	}

	const failed = session.failures;
	if (failed > 0) {
		setSignal('RESOLUCIÓN · CON ERRORES');
		logNote(`! ${failed} ${failed === 1 ? 'consulta ha fallado' : 'consultas han fallado'} por la red o el resolutor.`, 'warn');
		offerFallback(failed, session.count);
	} else {
		setSignal('RESOLUCIÓN · COMPLETADA');
		logNote(`✓ ${session.count} consultas a ${resolver.name}.`, 'ok');
	}
	if (session.count >= session.limit) logNote(`! Se ha llegado al límite de ${session.limit} consultas: algunas comprobaciones pueden estar incompletas.`, 'warn');
	resultsSection?.setAttribute('aria-busy', 'false');
	if (submit) submit.disabled = false;
	running = false;
	emitChange();
}

// ---------- Cambio de resolutor, siempre a petición del usuario ----------

function offerFallback(failed: number, total: number): void {
	if (!fallback) return;
	const current = getResolver(resolverId);
	const other = otherResolver(resolverId);
	const text = byId('fallback-text');
	if (text) {
		text.textContent =
			failed === total
				? `${current.name} no ha respondido. Puedes repetir la consulta con ${other.name}.`
				: `${failed} de ${total} consultas a ${current.name} han fallado. Puedes repetir la consulta con ${other.name}.`;
	}
	const button = byId<HTMLButtonElement>('fallback-retry');
	if (button) button.textContent = `Repetir con ${other.name}`;
	fallback.hidden = false;
}

byId('fallback-retry')?.addEventListener('click', () => {
	const from = getResolver(resolverId);
	const to = otherResolver(resolverId);
	setResolver(to.id);
	if (fallback) fallback.hidden = true;
	const note = byId('resolver-switched');
	if (note) {
		note.textContent = `Has cambiado de resolutor: ahora se consulta a ${to.name} en lugar de ${from.name}.`;
		note.hidden = false;
	}
	form.requestSubmit();
});

// ---------- Copiar enlace y Borrar todo ----------

shareButton?.addEventListener('click', () => {
	if (lastQueried) copyShareLink(shareButton, lastQueried);
});

byId('clear-all')?.addEventListener('click', () => {
	input.value = '';
	lastQueried = null;
	currentSession = null;
	if (shareButton) shareButton.disabled = true;
	setFieldError(input, errorEl, null);
	if (extractedEl) extractedEl.hidden = true;
	hideConfirm();
	if (fallback) fallback.hidden = true;
	const note = byId('resolver-switched');
	if (note) note.hidden = true;
	clearRecords();
	resetState();
	showResults(false);
	document.documentElement.classList.remove('has-report');
	resetLog('$ esperando una consulta', DEFAULT_QUERY_LIMIT);
	setSignal('ESPERANDO UNA CONSULTA');
	updateHeroCmd();
	emitChange();
	document.dispatchEvent(new Event('dns:clear'));
	input.focus();
});

// ---------- Enlace compartido: se lee al cargar, pero no se consulta solo ----------

const shared = readSharedValue();
if (shared) {
	input.value = shared;
	updateHeroCmd();
	const hint = byId('shared-hint');
	if (hint) hint.hidden = false;
}
