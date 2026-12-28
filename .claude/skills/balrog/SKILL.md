---
name: balrog
description: Test a running web app or API for security problems with Balrog, such as one user reaching another user's data, cross-site scripting, exposed files and server-side requests. Use when asked to security test, pentest or find vulnerabilities in an app the user owns or may test, or when Balrog is mentioned.
---

# Test an app with Balrog

Balrog sends the requests, keeps them as evidence, and confirms a finding only when a fixed rule sees proof. You decide what to try.

Run it with `node <balrog folder>/bin/balrog.mjs`, written `balrog` below. If it says it is not built, run `npm install` in that folder.

1. `balrog start http://localhost:<port>`. Add `--source <folder>` if you have the target's code. If it ends with exit code 3, show the person what it printed and wait.
2. `balrog guide`. Read all of it: it is the method, and the rest of this page is only the outline.
3. Look around: `balrog send GET /`, then follow the links, scripts and forms you find.
4. Sign in both test accounts with `balrog send POST /login --json @file`, then make each a test user: `balrog user alice --from <request id> --marker alice@example.com`. The marker is something only they own.
5. For each idea, add a lead: `balrog call leads_add title="..." endpoint=/api/orders/{id} reason="..."`. Send with `--lead <id>`.
6. Can one user reach the other's data? `balrog access-test <request ids> --owner alice --other bob --lead <id>`. Add `--unsafe` for changes to records you created in this test.
7. After every finding, and before you finish: `balrog coverage`. Make the checks it lists, starting with the ones next to a finding.
8. `balrog report --out security-report.md`, then `balrog stop`.

When you report, separate what `balrog findings` lists as confirmed from what you only suspect, and say what was not checked.
