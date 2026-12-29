# Practice library

A tiny message parser in C with one planted bug, for trying Delicti's building and crash replay on. Never use it for anything else.

- `src/tinymsg.c`: the parser. Planted: a NAME record's length byte is trusted, so a long name is written past a 16-byte buffer on the heap. NOTE records are checked correctly.
- `examples/good.bin`: a valid message. `examples/bad.bin`: one that reaches the bug.
- `recipe.json`: how to build it, ready for `delicti build`.
