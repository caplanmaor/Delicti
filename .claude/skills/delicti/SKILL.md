---
name: delicti
description: Test a running web app or API for security problems with Delicti, such as one user reaching another user's data, cross-site scripting, exposed files and server-side requests. Use when asked to security test, pentest or find vulnerabilities in an app the user owns or may test, or when Delicti is mentioned. Also for memory errors in C and C++ code.
---

# Test an app with Delicti

Delicti sends the requests, keeps them as evidence, and confirms a finding only when a fixed rule sees proof. You decide what to try.

Run it with `npx @caplanmaor/delicti`, written `delicti` below. In a clone of the repository, use `node <folder>/bin/delicti.mjs` after `npm install`.

1. `delicti start http://localhost:<port>`. Add `--source <folder>` if you have the target's code. If it ends with exit code 3, show the person what it printed and wait.
2. `delicti guide`. Read all of it: it is the method, and the rest of this page is only the outline.
3. With source code: `delicti recon`. It shows past fixes, open reports and advisories, and where in the code they point. Read the best ones and check whether the fix is complete.
   After each step, `delicti next` offers what to go on with. Tell the person in a sentence or two what the step showed, and offer them the choices.
4. Look around: `delicti send GET /`, then follow the links, scripts and forms you find.
   Write down every suspicion as you read, before you test any: `delicti suspect @ideas.txt`, one a line: what | where | cheapest test. Then test them all, a minute or two each, and close each with `delicti settle`. Only then go deep on one.
   For many requests, write a script and send it through the proxy that `delicti via` prints.
5. Sign in both test accounts with `delicti send POST /login --json @file`, then make each a test user: `delicti user alice --from <request id> --marker alice@example.com`. The marker is something only they own.
6. For an idea that needs more than a quick test, add a lead: `delicti call leads_add title="..." endpoint=/api/orders/{id} reason="..."`. Send with `--lead <id>`.
7. Can one user reach the other's data? `delicti access-test <request ids> --owner alice --other bob --lead <id>`. Add `--unsafe` for changes to records you created in this test.
   Then look for broken promises: `delicti promises` lists what the project says about who may see what, and `delicti compare <request ids>` shows what each user gets and what was held back at one address but given at another.
8. After every finding, and before you finish: `delicti coverage`. Make the checks it lists, starting with the ones next to a finding.
9. `delicti report --out security-report.md`, then `delicti stop`.

For C or C++ code instead of a running app, `delicti start --source <folder>` and `delicti guide code` replace steps 3 to 8.

When you report, separate what `delicti findings` lists as confirmed from what you only suspect, and say what was not checked.
