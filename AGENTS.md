# Balrog

A web security testing proxy that people and agents drive with the same tools. This file is for agents.

## Someone asked you to test an app with Balrog

Use the command line. It needs no window, no browser and no API key.

1. `npm install` in this folder, once. It also builds the command.
2. `node bin/balrog.mjs start http://localhost:<port>`. The app has to be running already.
3. `node bin/balrog.mjs guide`, and read all of it before you send anything. It explains how to test and what counts as proof.
4. Test. `help` lists the commands, `tools` lists everything else you can `call`.
5. Before you finish, run `coverage` and make the checks it lists. Then `report --out <file>`, and `stop`.

Use the full path to `bin/balrog.mjs` when you work from another folder.

Rules that are not yours to change:

- Test only what you were asked to test. An app on this computer can be tested straight away. Any other address needs a person: the command prints what they have to run, in a terminal of their own. Show them that and wait.
- Exit code 3 always means a person has to act. Never answer for them, edit Balrog's data to get past it, or send the request another way.
- Send every request to the target through Balrog, not with curl. Otherwise it is outside the limits and cannot become proof.
- Call something confirmed only if `findings` lists it as confirmed. Say what you did not check.
- Ask for two test accounts if the app has sign-in and you were not given any. Pass passwords with `--json -` or `--json @file`.

## You are changing Balrog itself

- `npm test`, `npm run typecheck`, `npm run build` (the desktop app), `npm run build:cli` (the command).
- `src/core/engine.ts` is the one place every action goes through. Scope, limits and approvals are enforced there, never in an interface.
- `src/core` and `src/cli` must run in plain Node: never import Electron there.
- A finding is confirmed only by a fixed rule or by the tester. Never add a way for an agent to confirm its own.
- `node scripts/vuln-lab.mjs` starts two vulnerable practice apps. `npm run bench` scores the agent on them and spends money on your model key; `-- --dry-run` does not.
