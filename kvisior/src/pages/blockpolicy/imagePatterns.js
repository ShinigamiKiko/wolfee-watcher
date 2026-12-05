import { RE2JS } from 're2js';
function imagePattern(mode, s) {
  if (mode === 'regex') {
    RE2JS.compile(s);
    return s;
  }
  const slash = s.indexOf('/'),
    host = s.slice(0, slash),
    path = s.slice(slash + 1);
  if (
    slash < 1 ||
    !/^([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*|\[[0-9a-f:]+\])(:[0-9]+)?$/.test(host) ||
    !(host === 'localhost' || /[.:]/.test(host)) ||
    !/^[-a-zA-Z0-9_.*:@/]+$/.test(path) ||
    path.startsWith('/') ||
    path.includes('//')
  )
    throw Error('Укажите реестр и путь, например harbor.rabota.ru/*.');
  return s
    .split('*')
    .map(part => RE2JS.quote(part))
    .join('.*');
}
export function compileImages(mode, raw) {
  const patterns = [
    ...new Set(
      raw
        .split(/\r?\n/)
        .map(s => s.trim())
        .filter(Boolean),
    ),
  ];
  if (!patterns.length) throw Error('Введите хотя бы один разрешённый шаблон образа.');
  const parts = patterns.map((s, i) => {
    try {
      return '(' + imagePattern(mode, s) + ')';
    } catch (e) {
      throw Error(`Строка ${i + 1}. ${e.message}`);
    }
  });
  return { images: { mode, patterns }, regex: RE2JS.compile('\\A(' + parts.join('|') + ')\\z') };
}
