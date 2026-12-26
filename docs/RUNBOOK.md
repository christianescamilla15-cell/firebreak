# When it wakes you up

The message says what was noticed, who is involved and what it did or wants to do. You have three possible answers, and the
message brings them ready to copy.

| You think | You say | What happens |
|---|---|---|
| it's an attack | `attack CASE` | it cuts everything in the case, and whatever comes out of it later, without asking again |
| it's honest work | `honest CASE` | what was waiting is dropped. What was already cut stays cut: see below |
| only part of it | `approve STEP` or `undo STEP` | that step |

```bash
aws sqs send-message --queue-url … --message-body 'attack 20260302-fc7053bf'
```

**When in doubt, say it is an attack.** Every cut can be taken back in seconds. What a thief copies in those minutes can't.

You can't answer about a case you are in. Somebody else has to.

## In the first five minutes

1. Ask the owner of the key whether it is them, by phone. Not by a message that the thief might be reading.
2. Answer.
3. Look at «What failed» and «Waiting for a yes» in the next message. Some things are always yours:
   - identities on the protected list;
   - sessions of Identity Center (`AWSReservedSSO_…`): they are ended there, not here;
   - a machine at work: cutting its role stops whatever it does;
   - the sixth person in an hour;
   - the root user, if the account isn't in an organization: change its password and erase its keys by hand.

## In the first hour

- **During a freeze nobody can create or change users, roles or keys**, except whoever is in `FIREBREAK_SPARED`. It ends by itself
  in 15 minutes. A deployment that fails with «explicit deny in a service control policy» is probably this.
- **A role that can't open other sessions** ends the same way, in 15 minutes.
- **A cut takes time to reach every service**: up to 11 minutes in S3 or DynamoDB when somebody measured it. Until then, the thief may still be reading.
- Change every secret that the report says was read. All of them, even if it was only a second.
- Look for what it left running in every region: machines, functions, containers, jobs, stacks. And for identity providers that nobody recognises.

## Before you clean up

- **Leave the cuts in place** for 12 hours if they are over a role, and 36 if they are over a user. That is how long the longest
  session can live. Undoing one sooner brings it back.
- Erase what the thief created: users, keys, roles, functions. Firebreak blocks them and doesn't erase anything, because it is evidence.
- `firebreak check ledger.jsonl` says whether anybody touched the ledger. The bucket keeps each line for a year.

## If it was a mistake

`honest CASE`, and then `undo STEP` for each thing it did. The message lists them. Then look at why:

- a partner's account: `FIREBREAK_PARTNERS`;
- somebody who does strange things for a living: `FIREBREAK_PROTECTED`, and it will always ask about them;
- a rule that is wrong: it's a file in `firebreak/rules`, and a test for it.

## If something happens to Firebreak

| Alarm | What it means | What to do |
|---|---|---|
| Silent | nobody is watching | look at the last lines of its log. When it starts again, it picks up what it left half done |
| Behind, Late | records wait, or arrive late | a thief gains that time. If it lasts, watch by hand |
| LostRecords | something could not be processed five times | it is in the `Lost` queue: read it, and don't trust it |
| CannotTell | it cut or it asked, and the message didn't go out | read the ledger |

**«Somebody is using Firebreak's own role».** If it had just been restarted, it may be about itself: when it dies between
doing something and writing it down, the next one doesn't recognise its own call. Look at the hour. If it doesn't
match a restart, the account where it runs has been broken into, and that comes first.
