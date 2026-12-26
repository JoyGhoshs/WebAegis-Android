const PATHS = {
  home: '<path d="M4 10.5 12 4l8 6.5V19a1 1 0 0 1-1 1h-4.5v-6h-5v6H5a1 1 0 0 1-1-1z"/>',
  scans: '<path d="M12 3.5 19 6v5.5c0 4.4-3 7.4-7 9-4-1.6-7-4.6-7-9V6z"/><path d="m9 12 2.2 2.2L15.2 10"/>',
  findings: '<path d="M6 21V4M6 5h11l-2.2 3.8L17 12.5H6"/>',
  chat: '<path d="M20 11.5c0 4-3.6 7-8 7-1.1 0-2.2-.2-3.2-.5L4.5 19.500l1.200-3.400A6.500 6.500 0 0 1 4 11.500c0-4 3.600-7 8-7s8 3 8 7z"/>',
  settings: '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  back: '<path d="M15 5l-7 7 7 7"/>',
  next: '<path d="M9 5l7 7-7 7"/>',
  close: '<path d="M6 6l12 12M18 6 6 18"/>',
  more: '<circle cx="12" cy="5.500" r="1.300" fill="currentColor"/><circle cx="12" cy="12" r="1.300" fill="currentColor"/><circle cx="12" cy="18.500" r="1.300" fill="currentColor"/>',
  minus: '<path d="M5 12h14"/>',
  download: '<path d="M12 4v11M7 10.500l5 5 5-5M5 20h14"/>',
  eye: '<path d="M2.500 12C4.600 8 8 6 12 6s7.400 2 9.500 6c-2.100 4-5.500 6-9.500 6s-7.400-2-9.500-6z"/><circle cx="12" cy="12" r="3"/>',
  hide: '<path d="M2.500 12C4.600 8 8 6 12 6s7.400 2 9.500 6c-2.100 4-5.500 6-9.500 6s-7.400-2-9.500-6z"/><circle cx="12" cy="12" r="3"/><path d="M4.500 4.500l15 15"/>',
  lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  search: '<circle cx="11" cy="11" r="6.500"/><path d="m20 20-4.200-4.200"/>',
  send: '<path d="M12 19V5M6 11l6-6 6 6"/>',
  history: '<circle cx="12" cy="12" r="8.500"/><path d="M12 7.500V12l3 2"/>',
  check: '<path d="m5 12.500 4.500 4.500L19 7.500"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>',
  trash: '<path d="M4.500 7h15M9.500 7V4.500h5V7M6.500 7l.8 12.500h9.400L17.500 7"/>',
};

export function icon(name, size = 22) {
  return `<svg class="icon" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${PATHS[name] || ''}</svg>`;
}

function keyOf(node) {
  return node.nodeType === 1 ? node.getAttribute('data-key') || node.id || '' : '';
}

function alike(a, b) {
  return a.nodeType === b.nodeType && a.nodeName === b.nodeName && keyOf(a) === keyOf(b);
}

function patchAttributes(current, next) {
  const keepOpen = current.nodeName === 'DETAILS';
  for (const { name, value } of [...next.attributes]) {
    if (keepOpen && name === 'open') continue;
    if (current.getAttribute(name) !== value) current.setAttribute(name, value);
  }
  for (const { name } of [...current.attributes]) {
    if (keepOpen && name === 'open') continue;
    if (!next.hasAttribute(name)) current.removeAttribute(name);
  }
}

function patchControl(current, next) {
  if (current.nodeName === 'INPUT') {
    if (current.type === 'checkbox') current.checked = next.checked;
    else if (current !== document.activeElement && current.value !== next.value) current.value = next.value;
  } else if (current.nodeName === 'TEXTAREA' || current.nodeName === 'SELECT') {
    if (current !== document.activeElement && current.value !== next.value) current.value = next.value;
  }
}

function patchNode(current, next) {
  if (current.nodeType !== 1) {
    if (current.nodeValue !== next.nodeValue) current.nodeValue = next.nodeValue;
    return;
  }
  patchAttributes(current, next);
  if (current.nodeName !== 'TEXTAREA') patchChildren(current, next);
  patchControl(current, next);
}

function patchChildren(parent, source) {
  const keyed = new Map();
  for (const child of parent.childNodes) {
    const key = keyOf(child);
    if (key) keyed.set(key, child);
  }
  let cursor = parent.firstChild;
  for (const next of [...source.childNodes]) {
    const key = keyOf(next);
    let match = null;
    if (key) {
      const known = keyed.get(key);
      if (known && alike(known, next)) match = known;
    } else if (cursor && alike(cursor, next)) {
      match = cursor;
    }
    if (!match) {
      parent.insertBefore(next, cursor);
      continue;
    }
    if (match === cursor) cursor = cursor.nextSibling;
    else parent.insertBefore(match, cursor);
    keyed.delete(key);
    patchNode(match, next);
  }
  while (cursor) {
    const following = cursor.nextSibling;
    cursor.remove();
    cursor = following;
  }
}

export function patch(root, html) {
  const template = document.createElement('template');
  template.innerHTML = html;
  patchChildren(root, template.content);
}
