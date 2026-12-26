# 7. Write it down before doing it

**Context.** The process can die at any point, and somebody will ask later what it did and why.

**Decision.** Each step goes to the ledger before it is done and after. Each line carries the fingerprint of the one
before, and is an object that can't be changed for a year. When it starts, it reads the last days, and does again what it
was about to do and didn't say it did. Every step can be done twice. Two processes at once can't write the same line: one of them stops.

**What it costs.** If it dies between doing and writing, it won't recognise its own call, and it may ask about it once.

**What was left out.** A database. It would be another thing to protect, and to keep up.
