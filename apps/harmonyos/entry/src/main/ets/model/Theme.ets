export interface PekoPalette {
  isDark: boolean;
  canvas: string;
  chrome: string;
  surface: string;
  card: string;
  inset: string;
  raised: string;
  line: string;
  subtleLine: string;
  ink: string;
  secondary: string;
  muted: string;
  accent: string;
  primary: string;
  wash: string;
  success: string;
  successWash: string;
  warning: string;
  warningWash: string;
  danger: string;
  dangerWash: string;
}

export interface AccentPreset {
  index: number;
  nameZh: string;
  nameEn: string;
  lightAccent: string;
  lightPrimary: string;
  lightWash: string;
  darkAccent: string;
  darkPrimary: string;
  darkWash: string;
}

export const ACCENT_PRESETS: AccentPreset[] = [
  {
    index: 0,
    nameZh: '晴蓝',
    nameEn: 'Azure',
    lightAccent: '#0062C4',
    lightPrimary: '#0066CC',
    lightWash: '#EBF4FF',
    darkAccent: '#54A6FF',
    darkPrimary: '#096EE5',
    darkWash: '#0D2038',
  },
  {
    index: 1,
    nameZh: '靛蓝',
    nameEn: 'Indigo',
    lightAccent: '#3B4CD4',
    lightPrimary: '#3F51DC',
    lightWash: '#EEF0FF',
    darkAccent: '#8E9AFF',
    darkPrimary: '#515FD4',
    darkWash: '#161A36',
  },
  {
    index: 2,
    nameZh: '紫色',
    nameEn: 'Purple',
    lightAccent: '#743AE6',
    lightPrimary: '#743AE6',
    lightWash: '#F3ECFF',
    darkAccent: '#C4B0FF',
    darkPrimary: '#7C4DFF',
    darkWash: '#201736',
  },
  {
    index: 3,
    nameZh: '玫红',
    nameEn: 'Rose',
    lightAccent: '#BE185D',
    lightPrimary: '#BE185D',
    lightWash: '#FDF0F6',
    darkAccent: '#F992C7',
    darkPrimary: '#C9246C',
    darkWash: '#2E1222',
  },
  {
    index: 4,
    nameZh: '琥珀',
    nameEn: 'Amber',
    lightAccent: '#A64D08',
    lightPrimary: '#A64D08',
    lightWash: '#FEF4E6',
    darkAccent: '#F5BE4F',
    darkPrimary: '#B5560A',
    darkWash: '#291C0B',
  },
  {
    index: 5,
    nameZh: '石墨',
    nameEn: 'Graphite',
    lightAccent: '#48484F',
    lightPrimary: '#3A3A40',
    lightWash: '#EFEFF2',
    darkAccent: '#D1D1D6',
    darkPrimary: '#52525B',
    darkWash: '#1E1E22',
  },
];

export function buildPalette(isDark: boolean, accentIndex: number): PekoPalette {
  const safeIndex = (Number.isInteger(accentIndex) && accentIndex >= 0 && accentIndex < ACCENT_PRESETS.length)
    ? accentIndex
    : 0;
  const preset = ACCENT_PRESETS[safeIndex];
  if (isDark) {
    return {
      isDark: true,
      canvas: '#000000',
      chrome: '#000000',
      surface: '#0E0E10',
      card: '#141417',
      inset: '#070708',
      raised: '#18181B',
      line: '#232327',
      subtleLine: '#17171A',
      ink: '#F5F5F7',
      secondary: '#A1A1A6',
      muted: '#7E7E85',
      accent: preset.darkAccent,
      primary: preset.darkPrimary,
      wash: preset.darkWash,
      success: '#3DD67A',
      successWash: '#0B2316',
      warning: '#F5BA45',
      warningWash: '#241B0A',
      danger: '#FF6961',
      dangerWash: '#2B1214',
    };
  }
  return {
    isDark: false,
    canvas: '#F5F5F7',
    chrome: '#EFEFF2',
    surface: '#FFFFFF',
    card: '#FFFFFF',
    inset: '#EAEAEF',
    raised: '#FFFFFF',
    line: '#DDDDE2',
    subtleLine: '#EBEBF0',
    ink: '#1D1D1F',
    secondary: '#515156',
    muted: '#6E6E73',
    accent: preset.lightAccent,
    primary: preset.lightPrimary,
    wash: preset.lightWash,
    success: '#167940',
    successWash: '#E8F7EE',
    warning: '#9E4F06',
    warningWash: '#FEF5E6',
    danger: '#C82626',
    dangerWash: '#FDECEC',
  };
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  const units: string[] = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex++;
  }
  if (unitIndex === 0) {
    return `${Math.round(value)} B`;
  }
  const decimals = value >= 100 ? 0 : (value >= 10 ? 1 : 2);
  return `${value.toFixed(decimals)} ${units[unitIndex]}`;
}

export function formatSpeed(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function delayColor(delayMs: number | null, palette: PekoPalette): string {
  if (delayMs === null || !Number.isFinite(delayMs) || delayMs <= 0) {
    return palette.muted;
  }
  if (delayMs < 200) {
    return palette.success;
  }
  if (delayMs < 500) {
    return palette.warning;
  }
  return palette.danger;
}
