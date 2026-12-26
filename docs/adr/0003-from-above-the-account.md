# 3. Cuts from above the account

**Context.** A cut made inside an account can be undone by any administrator of it, and AWS takes time to spread it. In
that gap [a thief that watches its own cuts takes them away](https://sonraisecurity.com/blog/fighting-eventual-consistency-based-persistence-an-analysis-of-notyet).

**Decision.** Cuts go into one policy of the organization, which nobody in the account can touch. If they don't fit, or there
is no organization, they are made inside. The account's root user can only be cut from above.

**What it costs.** One of the [ten policies](https://aws.amazon.com/about-aws/whats-new/2026/05/aws-organizations-increased-scp-quotas/) that AWS
allows on an account, and a role in the management account. That
role can do two things: read that policy and write it.

**What was left out.** Moving the account to a closed unit. It stops the thief and everybody else.
