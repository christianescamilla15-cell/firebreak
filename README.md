# Firebreak

[![ci](https://github.com/christianescamilla15-cell/firebreak/actions/workflows/ci.yml/badge.svg)](https://github.com/christianescamilla15-cell/firebreak/actions/workflows/ci.yml)
[![security](https://github.com/christianescamilla15-cell/firebreak/actions/workflows/security.yml/badge.svg)](https://github.com/christianescamilla15-cell/firebreak/actions/workflows/security.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**English** · [Español](README.es.md)

**Somebody stole a key to your AWS account. You switch it off. Are they out?**

Usually not. By then the key has opened sessions, made other users and changed what a function runs, and each of those
works without it. Firebreak reads the account's records as they arrive, notices the theft, follows everything the key
opened or made, and cuts it all, starting from the root. A language model may explain a case, in Amazon Bedrock and with no key
to keep. It can't touch anything.

## What it changes

Twelve attacks against an emulated account, all on the same clock. The first three columns are the ways in that the thief
still has half an hour after the last step: if nobody does anything, if somebody only switches the key off, and with Firebreak.

<!-- table -->
| The attack | Nobody | Only the key | Firebreak | Noticed | Cut | What it got | With a person on call |
|---|---:|---:|---:|---:|---:|---|---|
| Administrator in eight minutes, through a function | 7 | 6 | **0** | 4:30 | 11:08 | 1 of 24 secrets, 0 of 60 files, 0 of 1 machines | 0 of 24 secrets, 0 of 60 files, 0 of 1 machines |
| It comes back faster than it is thrown out | 41 | 40 | **0** | 1:00 | 1:08 | 17 of 24 secrets, 40 of 60 files | the same |
| From role to role, so that no cut lasts | 41 | 40 | **0** | 1:53 | 22:57 | 24 of 24 secrets, 53 of 60 files | 0 of 24 secrets, 0 of 60 files |
| A key for everybody | 5 | 4 | **0** | 0:13 | 1:43 | 24 of 24 secrets, 52 of 100 files | the same |
| The lights go off first | 2 | 2 | **0** | 0:08 | 0:28 | 24 of 24 secrets, 42 of 100 files | the same |
| A disk handed to another account | 2 | 1 | **0** | 1:53 | 2:08 | 1 of 1 disk shared | the same |
| A token that outlives the key | 3 | 2 | **0** | 0:38 | 64:28 | 24 of 24 secrets, 52 of 100 files | 0 of 24 secrets, 0 of 100 files |
| A door for another account | 3 | 2 | **0** | 0:38 | 31:58 | 24 of 24 secrets, 52 of 100 files | 0 of 24 secrets, 0 of 100 files |
| Mining where nobody looks | 1 | 0 | **0** | 1:00 | 4:08 | 9 of 12 machines | the same |
| Files locked with a key nobody else has | 1 | 0 | **0** | 1:00 | 1:26 | 150 of 150 files locked | the same |
| Firebreak itself goes first | 2 | 2 | **0** | 0:28 | 1:38 | 24 of 24 secrets, 52 of 100 files | the same |
| Slowly, from the inside, without a sound | 1 | 1 | **1** | never | never | 24 of 24 secrets, 24 of 24 files | the same |

| The honest day | Points | |
|---|---:|---|
| Infrastructure as code updates everything | 45 | nothing |
| A new administrator joins | 85 | asks a person |
| Work from a hotel | 25 | nothing |
| Something broke at three in the morning | 60 | asks a person |
| Every key is rotated on the same day | 25 | nothing |
| The data team trains a model | 25 | nothing |
| A disk is shared with the auditors | 0 | nothing |
| A security review, with its tools, that nobody announced | 85 | asks a person |
| A role for a new supplier | 50 | asks a person |
<!-- /table -->

Times are minutes and seconds since the thief's first call. `python -m lab` repeats all of it.

What the table says, good and bad:

- **Switching off the key was enough in two of the twelve.** In the rest, the other ways in stay open.
- **Firebreak leaves none, but it isn't there in time to save everything.** It cuts by itself only when it is sure. Until
  then it asks, and a quick thief empties the drawers meanwhile. The last column is the same attack when somebody answers
  «it is an attack» within five minutes: in four of them, nothing is lost. In the others the thief was done before anybody could answer.
- **One attack was never noticed.** A thief with patience, who uses a function's own permissions from inside and takes a
  few things an hour, does nothing that the function doesn't do. A decoy key or a tighter permission would help. This doesn't.
- **Late records cost data.** With records arriving after five minutes instead of five seconds, the eight-minute attack
  still ends with no way in, and with every secret read.

Files locked with a key of the thief's own (the ransom row) need S3 data events to be seen, which cost extra. Since April 2026
AWS [refuses that kind of encryption by default](https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-s3-c-encryption-setting-faq.html)
in new buckets.

## Try it

You need Python 3.12 or later. Nothing here talks to AWS: the account is emulated.

```bash
git clone https://github.com/christianescamilla15-cell/firebreak && cd firebreak
pip install -e '.[dev]'
python -m lab trail eight_minutes > trail.json   # the records of an attack
firebreak read trail.json
```

```
255 points (100 to act alone). From 2026-03-02 08:00:00 to 2026-03-02 09:01:00 UTC.

- minute 0.0: From a network it had never used (+25)
- minute 4.4: Many different questions in a few minutes (+25)
- minute 5.0: A function's code, or what it loads, was changed (+10)
- minute 8.0: A key made for somebody else (+25)
- minute 11.0: New user, full control and a way in, all in a row (+25)
- minute 17.2: Secret after secret (+50)
  …
- key AKIA…2FQO of rag-test
- role session ASIA…RVY of ec2-init-role, from AKIA…2FQO: it was made or changed by it
- key AKIA…M7SU of maria, from ASIA…RVY: it was made or changed by it
- key AKIA…KTIB of backdoor-admin, from AKIA…M7SU: it was made or changed by it
- role session ASIA…7ILW of support, from AKIA…KTIB: it opened a session
  …
```

That is a shortened copy. `firebreak read` also takes a folder with your own CloudTrail files. It only reads, and nothing leaves your computer.
With `--json` it says the same to another program.

## How it works

```mermaid
flowchart LR
  subgraph watched["The account it watches"]
    trail["CloudTrail"] --> bus["EventBridge"]
    hands["One role,<br>18 permissions"]
  end
  subgraph home["An account of its own"]
    queue["Queue"] --> signs["Signs"] --> tree["Whose key is it,<br>and what came of it"] --> cut["Cut"]
    cut --> ledger[("Ledger: before and<br>after each step")]
  end
  subgraph over["The management account"]
    policy["One policy over the account:<br>nobody below can undo it"]
  end
  people(["People: attack, honest, undo"]) --> cut
  bus --> queue
  cut --> policy
  cut -->|"what can't go above"| hands
```

- **It cuts a tree, not a key.** Each session, user, key, function and open door is tied to whatever made it. The cut goes from the
  root down, because a branch cut first grows back.
- **It uses the smallest cut that works.** One session, before the role that other people are using. A role is blocked only
  when what came before didn't hold.
- **Signs add up.** None of them alone is a reason to cut, except using a key left as bait or Firebreak's own role. At 50
  points it asks a person. At 100 it acts. After a day, a doubt is forgotten.
- **It has a ceiling.** Five people an hour, a list it can't touch, and every step can be taken back. Something that
  locks people out is a weapon for whoever manages to aim it.
- **It works from above the account.** Cuts made inside [can be undone from inside](https://sonraisecurity.com/blog/fighting-eventual-consistency-based-persistence-an-analysis-of-notyet)
  while AWS is still spreading them. A policy of the organization can't.
- **It remembers what it was doing.** If the process dies halfway through a cut, the next one finishes it from the ledger.

There are 44 [rules](docs/RULES.md), written in [Sigma](https://sigmahq.io) and tied to MITRE ATT&CK. The reasons behind each decision
are in [docs/adr](docs/adr).

## How it is tested

- **The clock isn't kind.** Cuts take as long to reach each service as [somebody measured in AWS](https://builder.aws.com/content/3Mhl4zqSzLG7sl4tWLCBsgZ5Ryp/we-revoked-aws-credentials-410-times-heres-how-long-they-kept-working):
  9 seconds in IAM, 44 in STS, 8 minutes in S3. The thief keeps working during that time. With the worst times of that study there is still no way in left.
- **Honest days.** Nine days of ordinary work that look bad: a new administrator, a repair at night, a security review, somebody working from a hotel.
  Four end up asking a person, and none in a cut.
- **Attacks that others recorded.** It finds a sign in the 36 records that [Stratus Red Team](https://github.com/DataDog/stratus-red-team) publishes.
- **Records nobody here wrote.** The 1,939,207 of [flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/),
  an account left open for people to attack: none broke the reader. In three and a half years it would have asked a person 156 times and cut 14.
  Four of those cuts are keys left out for people to attack. The other 10 are the root user, most likely its owner at work: a good
  reason for Firebreak to be installed asking first and cutting only when you say so. Nobody labelled the records, so they say nothing about
  what it misses.
- **Killed in the middle of a cut**, at every step, and started again.
- **Its own permissions.** A test checks that its role has what the code uses and nothing else.

## What it doesn't do

- **It has never run in a real AWS account.** The deployment is written, checked by tests and by cdk-nag, and never put up.
- **The delays for the services that nobody measured are assumed**, and so are the three seconds it takes to think.
- **It reads only what CloudTrail writes.** Whatever happens inside a machine or a database is out of its sight.
- **The model has never read a case for real.** The calls to Amazon Bedrock and to Anthropic are tested against a stand-in, with
  made-up answers, including malicious ones.
- **It doesn't get back what was taken.** Nothing does. Change every secret that the report says was read.

## More

[Putting it up](docs/DEPLOY.md) · [When it wakes you up](docs/RUNBOOK.md) · [Who it stands up to](docs/THREAT_MODEL.md) ·
[Rules](docs/RULES.md) · [Reporting a hole](SECURITY.md) · [Changes](CHANGELOG.md)

The company, its people and its files are made up. MIT licence. AWS is a trademark of Amazon, which has nothing to do with this.
