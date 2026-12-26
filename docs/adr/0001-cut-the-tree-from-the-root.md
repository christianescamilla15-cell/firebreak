# 1. Cut the tree, from the root down

**Context.** A stolen key opens sessions, and those make users and keys. Switching off the key leaves the rest working.

**Decision.** Each credential is tied to the one that opened it, made it, or changed what it runs. A case is the whole tree.
The cut starts at the root and goes down, one session at a time where a role is shared.

**What it costs.** Whoever honestly uses a user that a thief made, or a function it changed, is cut too.

**What was left out.** Cutting by address or by tool. Both change in a second, and honest people share them.
