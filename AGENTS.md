# Delicti

A web security testing proxy that people and agents drive with the same tools. This file is for agents.

## Someone asked you to test an app with Delicti

Use the command line. It needs no window, no browser and no API key.

1. Every command starts with `npx @caplanmaor/delicti`. In a clone of this repository, run `npm install` once and use `node bin/delicti.mjs` instead, with its full path when you work from another folder.
2. `npx @caplanmaor/delicti guide`, and read all of it before you send anything. It explains how to test and what counts as proof.
3. `npx @caplanmaor/delicti start http://localhost:<port>`. The app has to be running already.
4. Read first and write down every suspicion with `suspect`, then test each with the cheapest thing that shows it, then go deep. `help` lists the commands, `tools` lists everything else you can `call`.
   For C or C++ code instead of a running app: `start --source <folder or GitHub link>`, then read `guide code` and work as you would with a plain shell: the lists in the next steps are for web apps. If the app runs in a container of its own, add `--container <name>`, so that it is started again after a crash. With source code, begin with `recon`. `next` says what to go on with after each step.
5. Look for broken rules of the app itself, not only for known kinds of mistakes: `promises` and `compare`. Before you finish, run `coverage` and make the checks it lists. Then `report --out <file>`, and `stop`.

Rules that are not yours to change:

- Test only what you were asked to test. An app on this computer can be tested straight away. Any other address needs a person: the command prints what they have to run, in a terminal of their own. Show them that and wait.
- Exit code 3 always means a person has to act. Never answer for them, edit Delicti's data to get past it, or send the request another way.
- Send every request to the target through Delicti: with `send`, or from your own scripts through the proxy that `via` prints. Otherwise it is outside the limits and cannot become proof.
- Call something confirmed only if `findings` lists it as confirmed. Say what you did not check.
- Ask for two test accounts if the app has sign-in and you were not given any. Pass passwords in a file: `--json @file`, or `--data @file` for a form.

## You are changing Delicti itself

- `npm test`, `npm run typecheck`, `npm run build` (the desktop app), `npm run build:cli` (the command).
- `src/core/engine.ts` is the one place every action goes through. Scope, limits and approvals are enforced there, never in an interface.
- `src/core` and `src/cli` must run in plain Node: never import Electron there.
- A finding is confirmed only by a fixed rule or by the tester. Never add a way for an agent to confirm its own.
- `src/core/native` builds C and C++ code in containers. Its real tests need Docker: `DELICTI_DOCKER=1 npx vitest run test/native.test.ts test/live.test.ts`. `scripts/practice-lib` has a planted bug, and `scripts/practice-daemon` is a server with four.
- `src/core/native/live.ts` holds the Python module that drives servers. Delicti should add abilities and otherwise stay out of the agent's way: prefer a better tool to a longer guide.
- `node scripts/vuln-lab.mjs` starts two vulnerable practice apps. `npm run bench` scores the agent on them and spends money on your model key; `-- --dry-run` does not.
