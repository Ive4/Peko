// Faithful SVG ports of Peko's brand.slint mascot, geometric wordmark, and consistent 1.75px UI icons.

const HEAD_PATH =
  'M26.5 75.5 C25.9 72 25.4 69.8 25 68 C20.4 60 20.8 49 25.6 41.8 C24.4 34 25.2 24.5 29.2 24.6 C32.8 24.8 37.8 28.8 40.8 32.4 C46.8 30.8 53.2 30.8 59.2 32.4 C62.2 28.8 67.2 24.8 70.8 24.6 C74.8 24.5 75.6 34 74.4 41.8 C79.2 49 79.6 60 75 68 C74.6 69.8 74.1 72 73.5 75.5 Z';

const ERROR_HEAD_PATH =
  'M27.68 80.0 C26.63 76.61 25.85 74.5 25.21 72.76 C19.61 65.43 18.57 54.47 22.39 46.71 C20.18 39.13 20.03 31.89 22.84 31.72 C26.63 31.42 32.79 32.23 36.23 35.41 C41.97 33.04 48.32 32.2 54.47 33.0 C56.98 29.04 62.72 26.67 66.46 25.98 C69.21 25.42 70.94 32.45 70.77 40.34 C76.47 46.85 78.3 57.7 74.79 66.24 C74.62 68.07 74.42 70.32 74.28 73.87 Z';

/**
 * status: 'idle' | 'starting' | 'proxy' | 'tun' | 'guard' | 'error'
 * proxyVariant: 0 (local) | 1 (system) | 2 (pac) | 3 (system+pac)
 */
export function renderPekoMascot(status = 'idle', proxyVariant = 0) {
  const clipId = `peko-clip-${status}`;
  const isIdle = status === 'idle';
  const isError = status === 'error';
  const isGuard = status === 'guard';
  const isTun = status === 'tun';
  const isStarting = status === 'starting';

  const inkColor = isIdle ? 'var(--muted)' : 'var(--ink)';
  const ledgeColor =
    isIdle ? 'var(--muted)'
      : isStarting ? 'var(--warning)'
      : isTun ? 'var(--success)'
      : isGuard ? 'var(--accent)'
      : isError ? 'var(--danger)'
      : inkColor;

  const headOffsetY = isIdle ? 4.8 : isTun ? -1.4 : isGuard ? 1.4 : 0;
  const pawOffsetY = isGuard ? 0.6 : 0;

  let headMarkup = '';
  if (isError) {
    headMarkup = `
      <g>
        <path d="${ERROR_HEAD_PATH}" fill="var(--surface)" stroke="${inkColor}" stroke-width="5.2" stroke-linecap="round" stroke-linejoin="round"/>
        <path d="M33.66 54.2 L40.17 59.19 M39.41 53.44 L34.42 59.95 M56.07 51.25 L62.58 56.24 M61.82 50.49 L56.83 57.0"
              stroke="var(--danger)" stroke-width="4.0" stroke-linecap="round"/>
      </g>`;
  } else {
    let eyesMarkup = '';
    if (isIdle) {
      eyesMarkup = `<path d="M35.2 54.4 Q38.7 57.6 42.2 54.4 M57.8 54.4 Q61.3 57.6 64.8 54.4"
                          fill="none" stroke="${inkColor}" stroke-width="3.8" stroke-linecap="round"/>`;
    } else {
      const rx = isGuard ? 3.4 : 3.25;
      const ry = isGuard ? 2.8 : 3.25;
      eyesMarkup = `
        <rect x="${38.7 - rx}" y="${53.6 - ry}" width="${rx * 2}" height="${ry * 2}" rx="${rx}" fill="${inkColor}"/>
        <rect x="${61.3 - rx}" y="${53.6 - ry}" width="${rx * 2}" height="${ry * 2}" rx="${rx}" fill="${inkColor}"/>
        ${isGuard ? `
          <circle cx="37.6" cy="52.9" r="1.1" fill="var(--surface)"/>
          <circle cx="60.2" cy="52.9" r="1.1" fill="var(--surface)"/>` : ''}
      `;
    }
    headMarkup = `
      <g transform="translate(0 ${headOffsetY})">
        <path d="${HEAD_PATH}" fill="var(--surface)" stroke="${inkColor}" stroke-width="5.2" stroke-linecap="round" stroke-linejoin="round"/>
        ${eyesMarkup}
      </g>`;
  }

  let ledgeHighlight = '';
  if (status === 'proxy') {
    if (proxyVariant === 0) {
      ledgeHighlight = `<rect x="46" y="65.7" width="8" height="5.2" rx="2.6" fill="var(--muted)"/>`;
    } else if (proxyVariant === 1) {
      ledgeHighlight = `<rect x="43" y="65.7" width="14" height="5.2" rx="2.6" fill="var(--accent)"/>`;
    } else if (proxyVariant === 2) {
      ledgeHighlight = `<rect x="43" y="65.7" width="14" height="5.2" rx="2.6" fill="var(--success)"/>`;
    } else if (proxyVariant === 3) {
      ledgeHighlight = `
        <rect x="38" y="65.7" width="10" height="5.2" rx="2.6" fill="var(--accent)"/>
        <rect x="52" y="65.7" width="10" height="5.2" rx="2.6" fill="var(--success)"/>`;
    }
  } else if (isTun) {
    ledgeHighlight = `<circle cx="50" cy="68.3" r="3.6" fill="var(--success)"/>`;
  }

  const guardHalo = isGuard
    ? `<circle cx="50" cy="50" r="39" fill="none" stroke="var(--accent)" stroke-opacity="0.4" stroke-width="2.8"/>`
    : '';

  return `<svg class="peko-mascot peko-mascot-${status}" viewBox="0 0 100 100" aria-hidden="true">
    <defs>
      <clipPath id="${clipId}">
        <rect x="0" y="0" width="100" height="68.3"/>
      </clipPath>
    </defs>
    ${guardHalo}
    <g clip-path="url(#${clipId})">
      ${headMarkup}
    </g>
    <rect x="11.9" y="65.7" width="76.2" height="5.2" rx="2.6" fill="${ledgeColor}"/>
    ${ledgeHighlight}
    <rect x="24.5" y="${59.8 + pawOffsetY}" width="15" height="18" rx="7.5" fill="var(--surface)" stroke="${inkColor}" stroke-width="5.2"/>
    <rect x="60.5" y="${59.8 + pawOffsetY}" width="15" height="18" rx="7.5" fill="var(--surface)" stroke="${inkColor}" stroke-width="5.2"/>
  </svg>`;
}

export function renderPekoWordmark() {
  return `<svg class="peko-wordmark" viewBox="0 0 53 19" fill="none" role="img" aria-label="Peko">
    <path stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"
          d="M2.4 17V2H7.2a4.5 4.5 0 0 1 0 9H2.4 M15.2 12H25.2A5 5 0 1 0 23.8 15.5 M29 2V17 M36.8 7L29.4 12.6 M32.2 10.6L37.4 17"/>
    <path stroke="var(--accent)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"
          d="M40.6 12a5 5 0 1 0 10 0a5 5 0 1 0 -10 0"/>
  </svg>`;
}

const ICONS = {
  refresh:
    '<path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/>',
  copy:
    '<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  globe:
    '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
  chevron: '<path d="m6 9 6 6 6-6"/>',
  trash:
    '<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>',
  plus: '<path d="M5 12h14"/><path d="M12 5v14"/>',
  search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
  close: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
  zap: '<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>',
  reload: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>',
  moon: '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
  monitor: '<rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/>',
  arrowRight: '<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>',
  alert: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
  pause: '<rect x="14" y="4" width="4" height="16" rx="1"/><rect x="6" y="4" width="4" height="16" rx="1"/>',
  play: '<polygon points="6 3 20 12 6 21 6 3"/>',
  power: '<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>',
};

export function icon(name, className = 'icon') {
  const body = ICONS[name] || '';
  return `<svg class="${className}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}
