export interface Program { name: string; path: string; args: string[] }
export interface Recipe { script: string; files: Record<string, string>; programs: Program[]; /** The scripts it went on from, oldest first. */ before?: { script: string; ok: boolean }[] }

/** Characters that could make text on a screen look different from what would run, such as terminal codes and reversed text. */
const HIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g;
export const plain = (s: string) => s.replace(/\r\n/g, '\n').replace(HIDDEN, (c) => `<U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}>`);

/** The whole recipe as a person reads it before allowing it. Never shortened: what is left out could be what matters. */
export function recipeText(r: Partial<Recipe>): string {
  const part = (title: string, text: string) => `--- ${title}\n${plain(text).trimEnd()}`;
  return [
    part('build script, run in a container', r.script ?? ''),
    ...Object.entries(r.files ?? {}).map(([name, text]) => part(`added file ${plain(name)}`, text)),
    part('test programs', (r.programs ?? []).map((p) => `${p.name}: ${p.path} ${(p.args ?? ['{input}']).join(' ')}`).join('\n')),
  ].join('\n\n');
}
