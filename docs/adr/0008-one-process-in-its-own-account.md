# 8. One process, in an account of its own

**Context.** What looks after an account can't live in it. And the state of a case, spread over functions that run at the same time, loses races.

**Decision.** One process that stays up, in an account with nothing else. It has a public address, no open ports, and a way
out only to HTTPS: a NAT would cost more than the process does. It takes a role in the watched account.

**What it costs.** One process for each account. If it dies, nobody watches until it starts and learns again. The queue keeps the records.

**What was left out.** Step Functions and Lambda. Each record would have to find its case somewhere, and that takes longer than deciding.
