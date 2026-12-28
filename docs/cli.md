# Balrog in the terminal

`npm install` builds the command. Run it with `node bin/balrog.mjs`, or run `npm link` once to be able to type `balrog` anywhere. `balrog help` lists everything.

`start` opens a test in a small background process that keeps the project, the limits and the pace between commands. It ends with `stop`, or after 8 hours without a command. Projects are kept in `~/.balrog`, or in the folder named by `BALROG_HOME`. `balrog app` opens them in the desktop app.

## What needs you

An agent can start testing an app on your computer (`localhost` or `127.x.x.x`, with a port) by itself. These need you, typing in a terminal of your own:

| To allow | Command |
|---|---|
| Any other address, for a day | `balrog approve https://staging.example.com` |
| The same for longer, 90 days at most | `balrog approve https://staging.example.com --days 14` |
| One request that is waiting, such as one marked sensitive | `balrog approve request 3` |
| More requests in this test | `balrog approve requests 2000` |
| Changing records the agent did not create | `balrog approve change-others` |

An approval covers the exact scheme, host and port. `https://*.example.com` covers the subdomains.

This stops accidents. It can't stop an agent that sets out to get around it, because an agent with a terminal can send requests without Balrog. If that matters, run the agent in a sandbox that can only reach the target.

## In CI

`balrog run` does one unattended test with the built-in agent. It uses your own API key, and the model provider charges you for it.

```yaml
name: Security test
on: workflow_dispatch
jobs:
  balrog:
    runs-on: ubuntu-latest
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 24 }
      - run: npm ci && (npm start &) && npx --yes wait-on http://localhost:3000
      - run: git clone --depth 1 https://github.com/caplanmaor/balrog /tmp/balrog && cd /tmp/balrog && npm ci
      - run: node /tmp/balrog/bin/balrog.mjs run http://localhost:3000 --max-spend 2 --out report.md
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          BALROG_ACCOUNTS: ${{ secrets.BALROG_ACCOUNTS }} # such as: alice / password and bob / password
      - if: always()
        uses: actions/upload-artifact@v4
        with: { name: security-report, path: report.md }
```

Exit code 0 means the test finished and proved nothing at or above `--fail-on`. 4 means there are findings. 1 means it didn't finish, for example because a limit was reached. Results vary between runs, so a clean run doesn't mean the app is safe.

The report quotes parts of the target's responses. Don't upload it from a public repository.

To test a deployed site from CI, run `balrog approve https://staging.example.com --ci --days 30` on your own computer and save what it prints as the secret `BALROG_APPROVAL`. It is valid for that one address until it runs out.
