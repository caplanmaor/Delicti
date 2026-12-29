# Delicti in the terminal

Run it with `npx @caplanmaor/delicti`, or install it once with `npm install -g @caplanmaor/delicti` and type `delicti`. In a clone of the repository, use `node bin/delicti.mjs` after `npm install`. `delicti help` lists everything.

`start` opens a test in a small background process that keeps the project, the limits and the pace between commands. It ends with `stop`, or after 8 hours without a command. Projects are kept in `~/.delicti`, or in the folder named by `DELICTI_HOME`. In a clone, `delicti app` opens them in the desktop app.

## What needs you

An agent can start testing an app on your computer (`localhost` or `127.x.x.x`, with a port) by itself. These need you, typing in a terminal of your own:

| To allow | Command |
|---|---|
| Any other address, for a day | `delicti approve https://staging.example.com` |
| The same for longer, 90 days at most | `delicti approve https://staging.example.com --days 14` |
| One request that is waiting, such as one marked sensitive | `delicti approve request 3` |
| More requests in this test | `delicti approve requests 2000` |
| Changing records the agent did not create | `delicti approve change-others` |

An approval covers the exact scheme, host and port. `https://*.example.com` covers the subdomains.

This stops accidents. It can't stop an agent that sets out to get around it, because an agent with a terminal can send requests without Delicti. If that matters, run the agent in a sandbox that can only reach the target.

## C and C++ code

This part is new and needs Docker. It builds the code with memory-error checks, looks for inputs that crash it, and replays each crash until it can be trusted.

```sh
delicti start --source ./my-library
delicti build recipe.json
delicti fuzz parse --minutes 5 --seeds examples
delicti replay parse crash.bin
delicti crashes
```

The recipe is a JSON file with a build script and the test programs it makes. [scripts/practice-lib](https://github.com/caplanmaor/Delicti/tree/main/scripts/practice-lib) has a small library with a planted bug and a recipe that works.

The build runs in a container, on a copy of your source without its secret files. While it builds, it can reach only package sites and GitHub. You allow the first build of each project yourself, with `delicti approve request <id>`. A container makes a hostile build script much less dangerous, but it is not as strong as a virtual machine.

`fuzz` runs a test program on many changed inputs, starting from the examples you give it, with no network. It then replays what it found and counts crashes with the same cause once. Run it again to go on from where it stopped. Finding nothing is not proof that there is nothing: look at how many places in the code it reached.

`replay` runs the input five times, each time in a new container with no network. A crash that is the same every time and inside the project's code becomes a finding that needs review. It is confirmed only when you say so, with `delicti approve crash <finding id>`, after checking that real outside input can reach the code and that the test program uses it correctly.

Delicti keeps the last three builds of each project as Docker images, and its compilers as `delicti-native`. To remove them all: `docker image prune -a --filter label=dev.delicti=1`.

## In CI

`delicti run` does one unattended test with the built-in agent. It uses your own API key, and the model provider charges you for it.

```yaml
name: Security test
on: workflow_dispatch
jobs:
  delicti:
    runs-on: ubuntu-latest
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 24 }
      - run: npm ci && (npm start &) && npx --yes wait-on http://localhost:3000
      - run: npx --yes @caplanmaor/delicti@0.1 run http://localhost:3000 --max-spend 2 --out report.md
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          DELICTI_ACCOUNTS: ${{ secrets.DELICTI_ACCOUNTS }} # such as: alice / password and bob / password
      - if: always()
        uses: actions/upload-artifact@v4
        with: { name: security-report, path: report.md }
```

Exit code 0 means the test finished and proved nothing at or above `--fail-on`. 4 means there are findings. 1 means it didn't finish, for example because a limit was reached. Results vary between runs, so a clean run doesn't mean the app is safe.

The report quotes parts of the target's responses. Don't upload it from a public repository.

To test a deployed site from CI, run `delicti approve https://staging.example.com --ci --days 30` on your own computer and save what it prints as the secret `DELICTI_APPROVAL`. It is valid for that one address until it runs out.
