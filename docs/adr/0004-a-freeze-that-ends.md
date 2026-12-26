# 4. A freeze that ends by itself

**Context.** While a cut spreads, the thief can still make new users. [It took up to 11 minutes](https://builder.aws.com/content/3Mhl4zqSzLG7sl4tWLCBsgZ5Ryp/we-revoked-aws-credentials-410-times-heres-how-long-they-kept-working)
when somebody measured it.

**Decision.** If a case is making identities, nobody in the account makes or changes any for 15 minutes. Whoever is on
the list of the spared can. A role whose sessions keep opening others loses that one permission for the same time,
and only then, if it goes on, is it blocked.

**What it costs.** Deployments that touch roles fail during those minutes.

**What was left out.** Blocking the role at the second session. It did, at first, and left out everybody else who was using it.
