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

## Wide first, deep later

An agent that goes deep on its first idea misses most of what it saw. So it writes down every suspicion while it reads, tests each with the cheapest thing that would show it, and only then digs.

```sh
delicti suspect @ideas.txt
delicti suspects
delicti settle 3,4 "Bob gets Alice's note" --shown --requests 12,15
```

- `ideas.txt` has one suspicion a line: `what may be wrong | file:line or address | cheapest test`. The report lists each with how it came out, also the ones nobody tested.
- `settle` keeps what the agent says a test showed. It never confirms anything: for that a proof rule or you are needed.
- `via` prints the address of a proxy for the agent's own scripts. Requests from Python or curl then have the same scope, limits and records as `send`. `X-Delicti-As: bob` sends one as a test user, without the script seeing the session.
- `start http://localhost:3000 --container my-app` names the container the app runs in. When a request brings the app down, Delicti starts it again and keeps the request and the end of the log as a finding for you to review. It only does this for the container that serves the tested port, and only after a crash. If you stop it yourself, it stays stopped.
- `start --minutes 50` says how much time there is, so that the agent is told to go on while some is left.
- `script try.py` runs a script in a clean, offline copy of the C or C++ code that was built. It can try many inputs in one go.

A new test of an app on your own computer allows 5000 requests, up to 50 a second. For other addresses it is 500 and 10.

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

`delicti fuzz --stop <run>` ends a run early.

A failed build shows its first errors. `build --log <id>` shows the whole log, also while the build runs, and `build recipe.json --from <id>` goes on from what an earlier build left, even one that failed. Write `plain 'make'` in the script to get a normal build, without the memory checks, next to the checked one.

### A shell in the build

```sh
delicti shell "./server -f > /work/log 2>&1 &"
delicti shell "python3 /work/client.py" --file client.py
```

`shell` runs commands in a container that stays between commands. Your agent can start the real server there, talk to it, change the source, compile again and use gdb. It works on a copy with no way out, and it is closed when the test stops. What happens in the shell never counts as proof.

### Fuzzing a running server

```sh
delicti live --example > fuzz.py
delicti live fuzz.py --minutes 10
```

The script says how to start the server, what a good session looks like and how to send one step. `live` changes and reorders sessions, and watches for a crash, an end, silence, and memory, open files, disk or processor time that are not given back. It shortens the session that did it and goes on.

A known bug stops a server before it gets any further. Correct it in a copy of the source, search in that copy, and name the unchanged program as `real`: each hit is then tried on the unchanged one. Delicti plays every hit again in clean containers, and only what comes out every time becomes a finding for you to review. [scripts/practice-daemon](https://github.com/caplanmaor/Delicti/tree/main/scripts/practice-daemon) has a small server with planted mistakes and a script that works.

When it ends, it lists the functions it got only partly through, the lines it never reached and the functions that never ran.

### Research

For hard code you can keep a history of what was tried, so a dead end can be opened again and nothing is tried twice by accident. None of this is required.

```sh
delicti area "Length of a name record" --at src/tinymsg.c:read_name --reach "tinymsg_parse gets the raw message"
delicti dig 1 "Is the length checked before the copy?"
delicti fuzz parse --area 1 --seeds examples
delicti end 1 --learned "Never got past the header" --untried "Valid checksums" --read src/tinymsg.c:8-14 --close
delicti research
```

- `recon` reads the project's history for past security and crash fixes, looks for fixes that are only in other branches, and for a public GitHub project gathers its open reports, advisories and CVEs. It names the places in the code they point to. `recon "#199"` shows one in full. Only the public name of the project is sent, to GitHub and OSV, and `recon --offline` turns that off.
- `brief 1 --out work` gathers what a good test program for the area needs: the function, who calls it, how the project's own examples use it, what to set up and free, real example inputs, and what is already known there. It writes a recipe and a test program to start from.
- After each `fuzz`, Delicti judges the test program by what it measured: whether it reached the real function, how fast it is, and whether the same input always does the same. It shows the check in the code that stopped the inputs.
- `area` adds a place worth testing, and `branch <area>` adds one next to it that you noticed on the way.
- `dig` starts a round: one question on one area. It works on a closed area too, and shows what earlier rounds learned and left untried.
- `end` closes the round. Delicti adds what ran and how much of the function was reached, from its own records.
- `research` shows every area, the source files without notes, and which areas are worth another look, such as one that was closed although fuzzing never reached it. `research 1` shows every round on area 1.
- `looked` takes files off the list that need no research.

Up to three builds and runs go on at once, depending on your computer, and more wait their turn. A short script does not wait for them. To look past a bug you already found, let the build script correct it in a copy of the file and build a second test program from that copy. Delicti recognises the copy, and counts what is seen in it for the original file.

You and an agent can use these on the same project. Agents should read `delicti guide code` first.

### Crashes

`replay` runs the input five times, each time in a new container with no network. A crash that is the same every time and inside the project's code becomes a finding that needs review. It is confirmed only when you say so, with `delicti approve crash <finding id>`, after checking that real outside input can reach the code and that the test program uses it correctly.

```sh
delicti same 1 2 3 --why "The length is never checked" --fixed parse_fixed
delicti opinion 1 "Reached by any client. Compare len with the buffer size first." --severity high --not-known "Issues and changelog"
```

- `same` puts crashes with one cause under one finding. With `--fixed`, Delicti runs their inputs on the program that holds the fix, and none may crash. `delicti approve split <crash id>` takes one out again.
- `opinion` says how the crash is reached, how serious it is and whether it is already public (`--known <link>`). It goes in the report as the agent's words. It never confirms anything.

### Problems that are not crashes

A check that is skipped, or data that goes to the wrong one, crashes nothing. A script can show it:

```sh
delicti script poc.sh --file peer.py --shows "guest read the diary" --title "A guest reads the owner's diary" --why "src/diary.c:12 does not ask who is reading"
```

Delicti runs the script three more times, and the words have to come out each time. Then it runs it once with `DELICTI_CONTROL=1` set. The script has to leave out the attack then, and the words must not come out. That makes it a finding that needs review. When memory grows in both, print the amounts: `limits` in Delicti's `delicti_live` module plays both sides and compares them, or compares with a server nobody talks to.

A crash that takes a server and several messages is recorded with `script poc.py --crash`. The script has to print the crash report, and it runs three times. Read the script before you confirm it with `delicti approve crash <finding id>`.

Scripts have no way out, but they have hosts to play with: 10.9.0.1 to 10.9.0.4 and fd00::1 to fd00::4, with multicast. A server, a client and an attacker can each have an address.

### Inputs that cost too much

A small file that uses up the memory or the time of a service is a problem too, although nothing crashes.

```sh
delicti measure parse ordinary.xml nested.xml entities.xml
```

`measure` runs each input three times and says how long it took and how much memory it needed. An input that uses up either one, while the ordinary first one needs little, becomes a finding for you to review.

Delicti keeps the last three builds of each project as Docker images, and its compilers as `delicti-native`. To remove them all: `docker image prune -a --filter label=dev.delicti=1`.

## Sharing and privacy rules

Many real problems break no general rule. They break a rule of the app itself, such as "people you share with never see the names in a photo".

```sh
delicti promises share
delicti compare 12 15 18
```

- `promises` needs `--source`. It lists what the documentation and the comments say about who may see or do what, with file and line, and the newest features. Each promise is something to test.
- `compare` sends the same addresses as every test user and signed out. It shows field by field who gets what, and each value that was held back at one address and given at another.
- `call findings_proveWithheld` records such a value as a finding for you to review. A fixed rule checks the replies, but whether the value was meant to be private is your decision.
- `send POST /upload --form title=Test --form file=@photo.jpg` uploads a file as a browser does.
- `body <request id> --save <file>` keeps a picture the target sent, so that you can look at it.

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

## Following and steering the work

An agent can work on its own, and you can still see and change what it does.

```
delicti watch
```

Run this in a second terminal. It shows each step in plain words as it happens. Type a line and press Enter, and the agent gets it with its next step. `delicti steer "look at the login first"` does the same once.

`delicti next` offers two to four things to go on with, best first, each with why. They come from what was done and measured, and most commands end with them. Tell your agent which one you want, or let it take the first.

`delicti lookup finding 1` says what is worth finding out online about a finding, an area or a topic, and what to search for. Your agent searches with its own tools, and `note` keeps what it learned, with the address and what it changed. Nothing about a project that is not public goes into a search.

`delicti start --source https://github.com/owner/project` gets the code and its history, so a link is enough to begin.
