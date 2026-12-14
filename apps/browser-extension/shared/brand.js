// Consistent 1.75px stroke UI icons and dynamic toolbar icon canvas renderer.

const STATUS_COLORS = {
  offline: { fill: '#6e6e73', accent: '#6e6e73' },
  stopped: { fill: '#6e6e73', accent: '#6e6e73' },
  guard: { fill: '#0066cc', accent: '#0066cc' },
  proxy: { fill: '#0066cc', accent: '#0066cc' },
  direct: { fill: '#167940', accent: '#167940' },
  reject: { fill: '#c82626', accent: '#c82626' },
  failed: { fill: '#d97706', accent: '#d97706' },
  unknown: { fill: '#9e4f06', accent: '#9e4f06' },
};

/**
 * Draws Peko's minimal cat silhouette + status indicator onto a Canvas2D context
 * for chrome.action.setIcon, representing Peko & site status directly on the toolbar icon.
 * status: 'offline' | 'stopped' | 'guard' | 'proxy' | 'direct' | 'reject' | 'failed' | 'unknown'
 */
export function drawToolbarIcon(ctx, size, status = 'offline') {
  if (!ctx) return;
  const palette = STATUS_COLORS[status] || STATUS_COLORS.offline;
  const s = size / 32;
  ctx.clearRect(0, 0, size, size);

  // Rounded badge background with crisp subtle border
  ctx.save();
  ctx.scale(s, s);

  // Cat silhouette (ears + head)
  ctx.fillStyle = '#ffffff';
  ctx.strokeStyle = palette.fill;
  ctx.lineWidth = 2.6;
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';

  ctx.beginPath();
  ctx.moveTo(7.5, 24.5);
  ctx.quadraticCurveTo(5.5, 17.5, 7.5, 13.0);
  ctx.lineTo(8.2, 6.2);
  ctx.lineTo(12.6, 10.2);
  ctx.quadraticCurveTo(16.0, 9.2, 19.4, 10.2);
  ctx.lineTo(23.8, 6.2);
  ctx.lineTo(24.5, 13.0);
  ctx.quadraticCurveTo(26.5, 17.5, 24.5, 24.5);
  ctx.closePath();
  ctx.fill();
  ctx.stroke();

  // Eyes (sleeping line when offline/stopped, alert dots when active, X on error/reject)
  ctx.fillStyle = palette.fill;
  ctx.strokeStyle = palette.fill;
  if (status === 'offline' || status === 'stopped') {
    ctx.lineWidth = 1.9;
    ctx.beginPath();
    ctx.moveTo(10.8, 17.2);
    ctx.quadraticCurveTo(12.4, 18.8, 14.0, 17.2);
    ctx.moveTo(18.0, 17.2);
    ctx.quadraticCurveTo(19.6, 18.8, 21.2, 17.2);
    ctx.stroke();
  } else if (status === 'reject' || status === 'failed') {
    ctx.lineWidth = 2.0;
    ctx.beginPath();
    ctx.moveTo(11.0, 15.6);
    ctx.lineTo(13.8, 18.4);
    ctx.moveTo(13.8, 15.6);
    ctx.lineTo(11.0, 18.4);
    ctx.moveTo(18.2, 15.6);
    ctx.lineTo(21.0, 18.4);
    ctx.moveTo(21.0, 15.6);
    ctx.lineTo(18.2, 18.4);
    ctx.stroke();
  } else {
    ctx.beginPath();
    ctx.arc(12.4, 16.8, 1.8, 0, Math.PI * 2);
    ctx.arc(19.6, 16.8, 1.8, 0, Math.PI * 2);
    ctx.fill();
  }

  // Status bar at bottom
  ctx.fillStyle = palette.accent;
  ctx.beginPath();
  ctx.roundRect(5.5, 24.5, 21.0, 3.6, 1.8);
  ctx.fill();

  ctx.restore();
}

const ICONS = {
  copy:
    '<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  globe:
    '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
  chevron: '<path d="m6 9 6 6 6-6"/>',
  close: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>',
  moon: '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
  monitor:
    '<rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/>',
  alert:
    '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
  power: '<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>',
};

export function icon(name, className = 'icon') {
  const body = ICONS[name] || '';
  return `<svg class="${className}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}
