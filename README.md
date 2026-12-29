<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/caplanmaor/Delicti/main/docs/logo-dark.svg">
    <img src="https://raw.githubusercontent.com/caplanmaor/Delicti/main/docs/logo-light.svg" alt="Delicti" width="380">
  </picture>
</h1>

> **Early version.** Commands, reports and saved projects may still change between versions. It used to be called Balrog.

Delicti is an open source web security proxy with an AI agent built in. You give it a target and a couple of test accounts, and it maps the app, tries to break it, and shows you what it found.

The agent can't just claim it found something. A finding is confirmed only when a fixed check in the code sees the proof, like one user's private data showing up in another user's response, or when you confirm it yourself.

![The desktop app while an agent tests a practice app: leads appear on the graph, two are proved, and the evidence shows one user reading another user's profile](https://raw.githubusercontent.com/caplanmaor/Delicti/main/docs/demo-app.webp)

You can watch it work, take over at any point with F9, or ignore the AI and use the tools by hand. It has what you'd expect from a proxy: traffic history, intercept, a request editor, payload attacks and a decoder. It also has a two-user access tester, callback addresses for catching server-side requests, and checks for AI assistants that leak data or give up their system prompt.

The Coverage view shows which checks were made on each endpoint and which weren't, worked out from the requests that were sent. When something is found, Delicti looks for the same problem in the endpoints next to it.

Every finding keeps the requests that prove it. You can retest it after a fix, or export everything as a Markdown report with curl commands.

## Quick start

You need Node 22.16 or newer, on Windows, macOS or Linux. In a terminal, with your app running:

```sh
npx @caplanmaor/delicti start http://localhost:3000
npx @caplanmaor/delicti help
```

![The same check in the terminal: sign in as two users, then prove that one can read the other's profile](https://raw.githubusercontent.com/caplanmaor/Delicti/main/docs/demo-cli.webp)

Or let a coding agent do the work. Tell Claude Code, or any agent with a terminal:

> Security test my app on localhost:3000 with Delicti. Run `npx @caplanmaor/delicti guide` first and follow it. Test accounts: alice / password1 and bob / password2.

This needs no API key and no window. An app on your own computer can be tested straight away. For anything else, Delicti asks you to approve the address in your own terminal first. [docs/cli.md](docs/cli.md) covers that, and running a test in CI.

## The desktop app

The app adds the map, traffic history, intercept and a built-in agent. You'll need Chrome, Edge or Chromium. There's no installer yet, and so far it's only been tested on Windows.

```sh
git clone https://github.com/caplanmaor/Delicti.git
cd Delicti
npm install
npm run build
npm start
```

Add an OpenRouter or Claude API key in Settings to use the agent. If you'd rather use your own, Settings also has the command to connect Claude Code, or any other agent that speaks MCP.

To see it in action, start the vulnerable practice apps with `node scripts/vuln-lab.mjs` and tell the agent:

> Test http://127.0.0.1:4020. Accounts: alice / alice-pass-1 and bob / bob-pass-2.

For C and C++ code, add the source folder instead of a target. The Code tab then shows each area the agent works on, how much of it was reached, what is running and what was learned in each round. You approve the first build, and nothing runs outside a sealed container.

## Before you point it at something real

Only test systems you have permission to test. The agent stays inside the scope you set and has request and spend limits, but it doesn't ask before each request, including ones that change data. It holds back changes to records it didn't create, unless they are a test user's own or you allow it in Settings, but it can't recognize every such request (GraphQL changes, for example). You can also turn on approvals in Settings.

Your projects stay on your computer, but whatever the agent reads goes to your model provider. Delicti strips out cookies, tokens and recognizable keys first. It doesn't strip personal data.

## Contributing

`npm run dev` starts the app with live reload and `npm test` runs the tests. `npm run bench` runs the agent against the practice apps with your own key and scores what it found; `npm run bench -- --help` lists the options. It's all TypeScript. Start with `src/core/engine.ts`, which every action goes through, whether it comes from you or an agent. Issues and pull requests are welcome. [docs/releasing.md](docs/releasing.md) explains how a new version goes out.

Licensed under [Apache 2.0](LICENSE).
