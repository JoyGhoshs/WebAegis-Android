import { esc, truncMid, timeAgo } from '/core.js';
import { buildExplorationGraph } from '/exploration.js';
import { renderMarkdown } from '/markdown.js';
import { ui } from '/m/store.js';
import { chips, iconButton, plural, row, facts, sentence, empty, button } from '/m/parts.js';

const FAMILIES = {
  agents: ['Agents', ['agent']],
  target: ['Target', ['target']],
  assets: ['Pages and scripts', ['page', 'script', 'form']],
  endpoints: ['Endpoints', ['endpoint', 'api']],
  findings: ['Findings and leads', ['finding', 'candidate', 'lead']],
  actions: ['Actions', ['tool', 'browser', 'request', 'probe']],
};
const NODE = { width: 170, height: 46, column: 224, step: 58, top: 44 };
let cache = { stamp: '', graph: null };

function graphOf(scan) {
  const stamp = [scan.id, scan.status, ...['pages', 'scripts', 'endpoints', 'findings', 'candidates', 'leads', 'agents', 'toolRuns', 'browserActions', 'requests', 'probes', 'blackboard'].map((name) => (scan[name] || []).length)].join('/');
  if (cache.stamp !== stamp) cache = { stamp, graph: buildExplorationGraph(scan) };
  return cache.graph;
}

const familyOf = (type) => Object.keys(FAMILIES).find((key) => FAMILIES[key][1].includes(type)) || 'assets';

function drawing(scan) {
  const graph = graphOf(scan);
  const filter = ui.mapFilter;
  const present = new Set(graph.nodes.map((node) => familyOf(node.type)));
  const columns = Object.keys(FAMILIES).filter((key) => key === filter || key === 'target' || (filter === 'all' && present.has(key)));
  const place = new Map();
  let tallest = 1;
  columns.forEach((key, column) => {
    const nodes = graph.nodes.filter((node) => familyOf(node.type) === key);
    tallest = Math.max(tallest, nodes.length);
    nodes.forEach((node, index) => place.set(node.id, { node, x: 12 + column * NODE.column, y: NODE.top + index * NODE.step }));
  });
  const width = 24 + (columns.length - 1) * NODE.column + NODE.width;
  const height = NODE.top + tallest * NODE.step;
  const edges = graph.edges.map((edge) => {
    let from = place.get(edge.from);
    let to = place.get(edge.to);
    if (!from || !to) return '';
    if (from.x > to.x) [from, to] = [to, from];
    const x1 = from.x + NODE.width;
    const y1 = from.y + NODE.height / 2;
    const y2 = to.y + NODE.height / 2;
    const middle = (x1 + to.x) / 2;
    return `<path d="M${x1} ${y1}C${middle} ${y1} ${middle} ${y2} ${to.x} ${y2}"/>`;
  }).join('');
  const nodes = [...place.values()].map(({ node, x, y }) => `<g class="node node-${esc(node.type)}${node.extra?.severity ? ` node-${esc(node.extra.severity)}` : ''}" transform="translate(${x} ${y})" data-action="map-node" data-id="${esc(node.id)}" role="button" tabindex="0"><rect width="${NODE.width}" height="${NODE.height}" rx="4"/><text x="12" y="20">${esc(truncMid(node.label, 23))}</text><text x="12" y="36" class="faint">${esc(truncMid(node.sub || sentence(node.type), 27))}</text></g>`).join('');
  const titles = columns.map((key, column) => `<text class="column" x="${12 + column * NODE.column}" y="22">${esc(FAMILIES[key][0])}</text>`).join('');
  return { width, height, count: place.size, content: `${titles}<g class="edges">${edges}</g>${nodes}` };
}

export function mapTab(scan) {
  const graph = graphOf(scan);
  if (graph.nodes.length < 2) return empty('No map data', 'The map is built as the assessment discovers the target.');
  const filter = ui.mapFilter;
  const zoom = ui.mapZoom;
  const { width, height, count, content } = drawing(scan);
  return `<div class="filters">${chips([['all', 'Everything'], ...Object.entries(FAMILIES).filter(([key]) => key !== 'target').map(([key, [label]]) => [key, label])], filter, 'map-filter')}</div>
    <div class="map" data-key="map-${esc(scan.id)}-${filter}"><header><h2>Exploration map</h2><div>${iconButton('minus', 'Zoom out', 'map-zoom', { by: '0.8' })}${iconButton('plus', 'Zoom in', 'map-zoom', { by: '1.25' })}${iconButton('download', 'Export map', 'map-export')}</div></header><div class="map-scroll" tabindex="0"><svg width="${Math.round(width * zoom)}" height="${Math.round(height * zoom)}" viewBox="0 0 ${width} ${height}" role="group" aria-label="Map of the assessed target">${content}</svg></div></div>
    <p class="note">${plural(count, 'node')}. Pinch to zoom. Select a node to view its details and connections.</p>
    <section class="group"><div class="group-head"><h2>Timeline</h2></div><div class="rows">${graph.timeline.slice(0, ui.expanded.has('timeline') ? 90 : 12).map((event) => row({ title: esc(truncMid(event.text, 180)), sub: `<span class="line">${esc(sentence(event.type))}<b></b>${esc(event.at ? timeAgo(event.at) : 'No time')}</span>` })).join('')}${graph.timeline.length > 12 && !ui.expanded.has('timeline') ? `<button type="button" class="row row-link" data-action="expand" data-id="timeline">Show ${graph.timeline.length - 12} more</button>` : ''}</div></section>`;
}

export function zoomMap(box, value, x, y) {
  const zoom = Math.min(2.5, Math.max(0.2, value));
  const svg = box.querySelector('svg');
  const { width, height } = svg.viewBox.baseVal;
  const left = (box.scrollLeft + x) / ui.mapZoom;
  const top = (box.scrollTop + y) / ui.mapZoom;
  ui.mapZoom = zoom;
  svg.setAttribute('width', Math.round(width * zoom));
  svg.setAttribute('height', Math.round(height * zoom));
  box.scrollLeft = left * zoom - x;
  box.scrollTop = top * zoom - y;
}

async function mapFile(scan) {
  const { width, height, content } = drawing(scan);
  const root = getComputedStyle(document.documentElement);
  const color = (name) => root.getPropertyValue(`--${name}`).trim();
  const font = (await (await fetch('/m/fonts.css')).text()).split('\n').find((line) => line.includes('"IBM Plex Sans"')) || '';
  const outline = (name) => `.node-${name} rect{stroke:${color(name)};stroke-width:1.8}`;
  const style = `${font}text{font:500 12px "IBM Plex Sans",sans-serif;fill:${color('ink')}}.column{font-size:12.5px;font-weight:600}text.faint{font-size:11px;font-weight:400;fill:${color('ink-3')}}.edges path{fill:none;stroke:${color('line-strong')}}.node rect{fill:${color('paper')};stroke:${color('line-strong')}}.node-target rect{fill:${color('accent-soft')};stroke:${color('accent')}}${['critical', 'high', 'medium', 'low'].map(outline).join('')}`;
  const page = document.createElement('div');
  page.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}"><style></style><rect width="100%" height="100%" fill="#fff"/>${content}</svg>`;
  const svg = page.firstChild;
  svg.querySelector('style').textContent = style;
  for (const node of svg.querySelectorAll('[data-action]')) for (const name of ['data-action', 'data-id', 'role', 'tabindex']) node.removeAttribute(name);
  return { width, height, blob: new Blob([new XMLSerializer().serializeToString(svg)], { type: 'image/svg+xml' }) };
}

function dataUrl(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error('The image could not be read'));
    reader.readAsDataURL(blob);
  });
}

async function toImage({ width, height, blob }) {
  const picture = new Image();
  picture.src = await dataUrl(blob);
  await picture.decode();
  const scale = Math.min(2, 12000 / Math.max(width, height), Math.sqrt(24e6 / (width * height)));
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  canvas.getContext('2d').drawImage(picture, 0, 0, canvas.width, canvas.height);
  return new Promise((resolve, reject) => canvas.toBlob((image) => image ? resolve(image) : reject(new Error('The image could not be created')), 'image/png'));
}

export async function exportMap(scan, format) {
  const vector = await mapFile(scan);
  const blob = format === 'png' ? await toImage(vector) : vector.blob;
  const host = String(scan.config?.target || scan.target || '').replace(/^https?:\/\//, '').replace(/[^a-z0-9.-]+/gi, '-').replace(/^-+|-+$/g, '');
  const name = `webaegis-map-${host || scan.id}.${format}`;
  if (window.WebAegisApp) {
    window.WebAegisApp.saveFile(name, blob.type, (await dataUrl(blob)).split(',')[1]);
    return;
  }
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 10000);
}

export function mapNodeSheet(scan, id) {
  const graph = graphOf(scan);
  const node = graph.byId.get(id);
  if (!node) return { title: 'Item', body: '' };
  const extra = node.extra || {};
  const links = graph.edges.filter((edge) => edge.from === id || edge.to === id).map((edge) => graph.byId.get(edge.from === id ? edge.to : edge.from)).filter(Boolean);
  const pairs = Object.entries(extra).filter(([key, value]) => !['findingId', 'requestBodyPreview', 'responsePreview', 'outputPreview', 'summary', 'agentId', 'id'].includes(key) && value !== '' && value !== null && value !== undefined && typeof value !== 'object').map(([key, value]) => [sentence(key.replace(/([A-Z])/g, ' $1').toLowerCase()), sentence({ llm: 'AI' }[value] || String(value).slice(0, 280)).replace(/^Http/, 'http')]);
  const text = extra.outputPreview || extra.responsePreview || '';
  return {
    title: sentence(node.type),
    body: `<h2 class="finding-title">${esc(node.label)}</h2>${facts(pairs)}${extra.requestBodyPreview ? `<h3>Request</h3><pre class="code">${esc(extra.requestBodyPreview)}</pre>` : ''}${extra.summary ? `<div class="prose">${renderMarkdown(extra.summary)}</div>` : ''}${text ? `<pre class="code">${esc(text)}</pre>` : ''}${links.length ? `<h3>Connected to</h3><div class="rows">${links.slice(0, 25).map((link) => row({ title: esc(link.label), sub: esc(sentence(link.type)), action: 'map-node', values: { id: link.id }, chevron: true })).join('')}</div>` : ''}`,
    foot: extra.findingId ? `<footer class="foot">${button('Open finding', 'finding-open', { kind: 'primary', values: { scan: scan.id, id: extra.findingId } })}</footer>` : '',
  };
}
