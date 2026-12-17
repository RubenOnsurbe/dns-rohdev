/**
 * Exportación del informe: copiar en Markdown, descargar .md e imprimir.
 * Copiado de mailheader-rohdev y adaptado. La descarga usa un Blob local: nada sale a la red.
 */
import { buildReport } from '../lib/report';
import { byId, copyWithFeedback } from './dom';
import { state } from './state';

const report = () => buildReport(state, new Date());

function update(): void {
	const text = report();
	const preview = byId('export-preview');
	if (preview) preview.textContent = text;
	const print = byId('print-report');
	if (print) print.textContent = text;
}

document.addEventListener('dns:change', update);

byId('export-copy')?.addEventListener('click', (event) => {
	const text = report();
	if (text) void copyWithFeedback(event.currentTarget as HTMLButtonElement, text);
});

byId('export-download')?.addEventListener('click', () => {
	const text = report();
	if (!text) return;
	const name = state.input ? (state.input.kind === 'ip' ? state.input.ip.replace(/:/g, '-') : state.input.ascii) : 'dns';
	const url = URL.createObjectURL(new Blob([text], { type: 'text/markdown;charset=utf-8' }));
	const a = document.createElement('a');
	a.href = url;
	a.download = `informe-dns-${name}.md`;
	document.body.append(a);
	a.click();
	a.remove();
	window.setTimeout(() => URL.revokeObjectURL(url), 1000);
});

byId('export-print')?.addEventListener('click', () => {
	update();
	window.print();
});

// También con Ctrl+P.
window.addEventListener('beforeprint', update);
