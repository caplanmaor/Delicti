# Balrog

Balrog is an open source web security proxy with an AI agent built in. You give it a target and a couple of test accounts, and it maps the app, tries to break it, and shows you what it found.

The agent can't just claim it found something. A finding is confirmed only when a fixed check in the code sees the proof, like one user's private data showing up in another user's response, or when you confirm it yourself.

![Balrog after testing two practice apps](docs/research-graph.png)

You can watch it work, take over at any point with F9, or ignore the AI and use the tools by hand. It has what you'd expect from a proxy: traffic history, intercept, a request editor, payload attacks and a decoder. It also has a two-user access tester, callback addresses for catching server-side requests, and checks for AI assistants that leak data or give up their system prompt.

![A confirmed finding: Dave's session returns Carol's ticket](docs/finding.png)

The Coverage view shows which checks were made on each endpoint and which weren't, worked out from the requests that were sent. When something is found, Balrog looks for the same problem in the endpoints next to it.

Every finding keeps the requests that prove it. You can retest it after a fix, or export everything as a Markdown report with curl commands.

## Running it

You'll need Node 22.13+ and Chrome, Edge or Chromium. There's no installer yet, and so far it's only been tested on Windows.

```sh
git clone https://github.com/caplanmaor/balrog.git
cd balrog
npm install
npm run build
npm start
```

Add an OpenRouter or Claude API key in Settings to use the agent. If you'd rather use your own, Settings also has the command to connect Claude Code, or any other agent that speaks MCP.

To see it in action, start the vulnerable practice apps with `node scripts/vuln-lab.mjs` and tell the agent:

> Test http://127.0.0.1:4020. Accounts: alice / alice-pass-1 and bob / bob-pass-2.

## From the terminal

Balrog also works without the window, so a coding agent can use it on its own. Tell Claude Code, or any agent with a terminal:

> Clone https://github.com/caplanmaor/balrog, then use it to test the app running on localhost:3000.

[AGENTS.md](AGENTS.md) tells the agent what to do. You can type the same commands yourself:

```sh
node bin/balrog.mjs start http://localhost:3000
node bin/balrog.mjs help
```

An app on your own computer can be tested straight away. For anything else, Balrog asks you to approve the address in your own terminal first. [docs/cli.md](docs/cli.md) covers that, and running a test in CI.

## Before you point it at something real

Only test systems you have permission to test. The agent stays inside the scope you set and has request and spend limits, but it doesn't ask before each request, including ones that change data. It holds back changes to records it didn't create, unless they are a test user's own or you allow it in Settings, but it can't recognize every such request (GraphQL changes, for example). You can also turn on approvals in Settings.

Your projects stay on your computer, but whatever the agent reads goes to your model provider. Balrog strips out cookies, tokens and recognizable keys first. It doesn't strip personal data.

## Contributing

`npm run dev` starts the app with live reload and `npm test` runs the tests. `npm run bench` runs the agent against the practice apps with your own key and scores what it found; `npm run bench -- --help` lists the options. It's all TypeScript. Start with `src/core/engine.ts`, which every action goes through, whether it comes from you or an agent. Issues and pull requests are welcome.

Licensed under [Apache 2.0](LICENSE).
