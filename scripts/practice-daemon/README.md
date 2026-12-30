# noted

A small server with four planted mistakes: a copy without a length check, use after free, memory that is never given back, and a command that stops everybody else. It is for trying `delicti build`, `shell` and `live` on something that runs.

```sh
delicti start --source scripts/practice-daemon
delicti build scripts/practice-daemon/recipe.json
delicti live scripts/practice-daemon/live.py --minutes 1
```
