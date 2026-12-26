# Who it stands up to, and who it doesn't

Each row says what checks it. The attacks are in `lab/attacks.py`.

## What it protects

How long a stolen key keeps working, and everything that comes out of it. It doesn't protect the data: by the time it notices,
some may be gone.

## Who it stands up to

| Someone who… | gets | because | checked in |
|---|---|---|---|
| has a stolen key and opens sessions with it | cut, with all of them | each session is tied to the one that opened it | `lab: eight_minutes` |
| makes keys, users or passwords for later | the same | what was made hangs from who made it | `lab: key_factory` |
| gives itself back what is taken away, before AWS spreads the cut | nothing | the cut is above the account, and for 15 minutes nobody makes identities | `lab: grows_back` |
| opens a session from another, so that none is old | the same | the chain is held first, and the role is blocked if that wasn't enough | `lab: role_after_role` |
| asks for a token that outlives the key | the same | the cut is over the user too, not only the key | `lab: token_for_later` |
| lets another account in, or hands it a disk | the door closed | it takes out that account and leaves the rest | `lab: door_from_outside`, `disk_given_away` |
| has the key of the account's root user | cut | only the policy above can, and it does | `test_above`, `test_respond` |
| switches off the records | them on again, from the first sign | nobody is harmed by it, so it doesn't ask | `lab: lights_off` |
| leaves something running: a function, a machine, a task | cut | whoever set it running, or got into it, answers for its sessions | `test_respond` |
| leaves the key to a single service, such as the AI models | cut | it is tied and switched off like the others, though it isn't in the list of access keys | `test_respond` |
| goes for Firebreak first | nothing, from inside the account | nobody there can touch its role or the rule that sends the records | `lab: goes_for_firebreak` |
| writes orders for the model inside a name | nothing | the model sees aliases and no free text, and its answer is a form that decides nothing | `test_investigate` |
| puts a `*` where a name goes, so that the cut reaches everybody | a step that fails | only characters that mean themselves go into a policy | `test_respond` |
| makes it cut honest people | five an hour, at most | from there on it asks | `test_respond` |
| changes the ledger | gets caught | each line carries the fingerprint of the one before, and the bucket keeps them for a year | `test_ledger` |
| answers for somebody else | nothing | who says yes is AWS's word, not the message's, and nobody answers about their own case | `test_watch`, `test_respond` |

## Who it doesn't

- **Whoever is patient.** A function's own permissions, used from inside, a few things an hour: `lab: slow_and_quiet`. It isn't noticed.
- **Whoever is quick, in the first minutes.** Records take seconds or minutes to arrive, and cuts take minutes to spread.
- **Whoever controls its own account.** Its role can put policies on others, so whoever holds it can give themselves any power in
  the watched account. That is why it lives alone, why only one role can take it, and why its use by anybody else is worth 100 points.
- **Whoever controls the management account.** That is above everything, this included. Service control policies don't apply there.
- **The root user, if there is no organization.** From inside there is no way to cut it. It tells you, and you change the password.
- **Whoever is already inside a machine or a database** and doesn't call AWS.
- **What was left running by other means.** A service of ECS, a Glue job, a stack or a notebook use a role without saying who
  started them. They show up as sessions that nobody opened. During the freeze no new ones can be given a role; look for the ones before by hand.
- **Whoever brings their own identity provider.** It is noticed, and it is worth 50 points. Erasing it is for a person.
- **A region that nobody sends.** The rule has to be in each one. Close the ones you don't use.
- **Whoever fills it with noise.** A flood of calls delays the queue. An alarm says so, and nothing else happens.

## The six usual questions

| | Where it could happen | What there is |
|---|---|---|
| Pretending to be somebody | another account sends made-up records | the bus only takes them from the watched account |
| | somebody sends «honest» in another name | `SenderId`, which AWS writes |
| Changing things | the ledger, the policy | a chain and a lock; it reads back each thing it writes |
| Denying it | «it wasn't me who approved it» | each answer goes to the ledger with who gave it |
| Seeing too much | reports with names of people and keys | encrypted topic and bucket; the model gets aliases |
| Stopping it | silence, noise, a dead process | five alarms, and it picks up where it was |
| Getting more power | its role | see above: it's the main risk that was accepted |
| | the key for the model | in Bedrock there is none: it signs with its role, which may ask two models |

## Costs that were accepted

- During a freeze, a deployment that touches roles fails. Up to 15 minutes, unless it's on the list of who is spared.
- A cut session takes with it whatever honest work shared that same session.
- If it dies between doing something and writing it down, it may ask once about its own call.
- The names of users and roles go to the ledger and to whoever is on call. That is personal data in most countries.
