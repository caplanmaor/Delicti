import { z } from 'zod';
import type { Engine } from './engine.js';
import { normalizeEndpoint } from './leads.js';
import { actorLabel, BlockedError } from './types.js';

/**
 * Suspicions, written down while reading and tested one after another. Comparing runs showed that what gets missed is seldom
 * code nobody read: it was on the screen, looked odd or not, and was never written down, because the work had gone deep on something else.
 */
export interface Idea { id: number; ts: number; author: string; text: string; where: string; test: string; /** `left`: given up without a test. */ state: 'open' | 'shown' | 'no' | 'left'; note: string; leadId: number | null; findingId?: number }

export const ideasOf = (e: Engine) => e.store.kvGet<Idea[]>('ideas', []);
export const openIdeas = (e: Engine) => ideasOf(e).filter((i) => i.state === 'open');

/** How the work goes, for any agent and any kind of project. Short on purpose: long instructions crowd out the agent's own thinking. */
export const METHOD = `How to work: wide first, deep later.
1. READ, and write down every suspicion the moment you have it, with where it is and the cheapest test for it. Do not judge, look closer or test yet. Read everything an outsider or a user with few rights can reach, not only what past fixes point to. Ten to forty suspicions are normal, and what is not written down is lost.
2. TEST each one with the cheapest thing that can show it, a minute or two each, many in one script. A real request to the running app beats a model of the code. Settle each at once: shown, or no and why.
3. After each hit, look for the same mistake everywhere else at once: it is the cheapest next find. When the list is empty and time is left, read what you have not read, and write down more. An empty list is not the end of the work.
4. Only at the end go deep: smallest input, how bad it is, whether it is known, what fixes it. One proof is enough until then. Do not build fixed versions, do not wait for anything that can run in the background.
Ask of every piece of code:
- Who may call this, and is the same thing reachable another way (another command, a scene, a script, a file, a socket, an export) where the check is missing?
- What does it believe about the sender? Take every kind of message or request in turn: is it checked that this one owns the thing, or was offered it, or may end it? Send it as a stranger, as another user, and with an id that has a special meaning, such as 0 or the server's own.
- Put all handlers in one list, with the checks each one makes. Creating is often checked where ending, answering and announcing are not.
- What does it trust that can change or be chosen: a position in a list, a name, a cached copy, a token made earlier, an id inside a body?
- What if the other side answers early, late, twice, out of order, only half, or skips a step and acts as if it was done? What if this side cancels, closes or runs out of time meanwhile, and what is still held then?
- Which errors end the whole program, or leave it running without doing its work? List what can throw or give up, and who can cause it.
- What happens after somebody is deleted, renamed, loses rights, or a second step comes without the first?
- Where does text from a user with few rights show up for one with more? Can the filter in between be passed with another spelling?
- Sizes, counts, depth, patterns: what if it is huge, negative, nested ten thousand times, or almost matches a pattern? Does one user's input stall everybody? Does it still hurt after a restart, because it was stored?
- What does a library it uses do by default that nobody switched off?
- What is handed back that was never filled in, never closed, or never meant for this reader?
- A check that exists in one place for a reason: where is its twin without it?`;

const item = z.object({
  text: z.string().trim().min(3).max(400).describe('What may be wrong.'), where: z.string().trim().max(200).default('').describe('File and line, or the address.'),
  test: z.string().trim().max(400).default('').describe('The cheapest thing that would show it.'),
});

/** Time the work was given. Null when nobody said. */
export function timeOf(e: Engine): { used: number; of: number } | null {
  const t = e.store.kvGet<{ from: number; minutes: number } | null>('time', null);
  return t ? { used: Math.round((Date.now() - t.from) / 60_000), of: t.minutes } : null;
}

export function registerIdeas(e: Engine) {
  e.define({
    name: 'ideas.add', tool: 'agent', effect: 'draft', schema: z.object({ ideas: z.array(item).min(1).max(100) }),
    description: 'Write down suspicions, many at once, while you read. Each says what may be wrong, where, and the cheapest test. Do this before testing any of them.',
    run: (e, p, actor) => {
      const all = ideasOf(e), had = new Set(all.map((i) => `${i.text}\0${i.where}`)), fresh = p.ideas.filter((i) => !had.has(`${i.text}\0${i.where}`));
      let id = all.at(-1)?.id ?? 0;
      const made = fresh.map((i): Idea => ({ ...i, id: ++id, ts: Date.now(), author: actorLabel(actor), state: 'open', note: '', leadId: null }));
      e.store.kvSet('ideas', [...all, ...made]);
      e.changed('leads');
      return { result: { ids: made.map((i) => i.id), open: openIdeas(e).length }, detail: `${made.length} ideas` };
    },
  });
  e.define({
    name: 'ideas.list', tool: 'agent', effect: 'read', schema: z.object({ all: z.boolean().default(false) }),
    description: 'The suspicions that are not tested yet, or all of them.',
    run: (e, p) => ({ result: { ideas: p.all ? ideasOf(e) : openIdeas(e), time: timeOf(e) } }),
  });
  e.define({
    name: 'ideas.settle', tool: 'agent', effect: 'draft',
    schema: z.object({
      ids: z.array(z.number().int()).min(1).max(50), shown: z.boolean().default(false).describe('True when a test showed the problem.'), untested: z.boolean().default(false).describe('True when you give it up without a test, with why in the note. It is reported as not tested, never as fine.'), note: z.string().trim().min(3).max(600).describe('What the test showed, in a sentence.'),
      findingId: z.number().int().optional().describe('The finding that shows it, when there is one.'),
      requestIds: z.array(z.number().int()).max(50).default([]).describe('The requests that show it. Needed for a problem in the running app: they become its evidence on the map.'),
    }),
    description: 'Say how the test of a suspicion came out. With requests, a shown problem is put on the map as a claim with its evidence. It is not a confirmed finding: only proof makes one.',
    run: (e, p, actor) => {
      if (p.shown && p.untested) throw new Error('It is either shown or not tested.');
      const all = ideasOf(e), mine = all.filter((i) => p.ids.includes(i.id));
      const gone = p.ids.filter((id) => !mine.some((i) => i.id === id));
      if (gone.length) throw new Error(`There is no idea ${gone.join(', ')}.`);
      const sent = p.requestIds.map((id) => { const r = e.store.getRequest(id); if (!r) throw new Error(`No request ${id}`); return r; });
      if (p.findingId && !e.store.getFinding(p.findingId)) throw new Error(`There is no finding ${p.findingId}.`);
      // For a running app the requests are the evidence. What ran in a container is recorded there.
      if (p.shown && !sent.length && !p.findingId && !e.store.kvGet<unknown[]>('sources', []).length) throw new BlockedError('Name the requests that show it, with requestIds.');
      let leadId: number | null = null;
      if (p.shown && sent.length) {
        const lead = e.store.addLead({ title: mine[0].text.slice(0, 120), kind: 'lead', parentId: null, note: `${mine[0].where}${mine[0].where ? '. ' : ''}${mine.map((i) => i.test).filter(Boolean).join(' ')}`.slice(0, 2000), endpoint: normalizeEndpoint(sent.at(-1)!.path), author: actorLabel(actor), placedByTester: false });
        e.store.creditRequests(lead.id, p.requestIds, true);
        lead.claim = p.note;
        e.store.saveLead(lead);
        leadId = lead.id;
      }
      e.store.kvSet('ideas', all.map((i) => (p.ids.includes(i.id) ? { ...i, state: p.shown ? 'shown' : p.untested ? 'left' : 'no', note: p.note, leadId, ...(p.findingId ? { findingId: p.findingId } : {}) } : i)));
      e.changed('leads');
      return { result: { leadId, open: openIdeas(e).length }, detail: `${p.ids.length} settled` };
    },
  });
}
