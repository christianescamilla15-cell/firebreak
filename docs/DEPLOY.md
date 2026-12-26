# Putting it up

Nobody has done this in a real account yet. The templates are checked by tests and by cdk-nag, and that is all. Start with an
account that doesn't matter.

You need three accounts of the same organization. If Firebreak lived in the account it watches, a thief there would find it.

| Account | What goes there |
|---|---|
| home | where it runs: a queue, one process, the ledger. An account for security, with nothing else in it |
| watched | a rule that sends the records in each region, and one role with 18 permissions |
| management | one policy over the watched account, and a role that can only change that one |

## Before

1. The watched account needs a CloudTrail trail with management events. S3 data events are optional: without them, files being
   locked or downloaded can't be seen.
2. Service control policies have to be enabled in the organization. AWS allows ten on each account, and this uses one.
3. Build the image and keep its digest. The template refuses a tag, because a tag can change.

```bash
docker build --platform linux/arm64 -t $REGISTRY/firebreak . && docker push $REGISTRY/firebreak
```

## The order

```bash
cd deploy && pip install -r requirements.txt && npm install -g aws-cdk
export ARGS="-c home=111111111111 -c watched=222222222222 -c management=333333333333 -c image=$REGISTRY/firebreak@sha256:…"

cdk deploy firebreak-above $ARGS                    # tells you the id of the policy
cdk deploy firebreak-home  $ARGS -c policy=p-…      # tells you the topic: subscribe whoever is on call
cdk deploy firebreak-watched-us-east-1 $ARGS        # and records start to arrive
```

For more regions, `-c regions=us-east-1,eu-west-1` in every command. `us-east-1` always goes: IAM and STS leave their records there.

Then give the policy `firebreak-may-say-yes` to the people who will answer. Nobody else can.

**Don't deploy `firebreak-above` again during a case.** It would write the policy as it was at the start, and undo the cuts.

## The first weeks

It starts asking about everything. That is on purpose: read what it would have done, answer, and add what it got wrong to the
settings. When a few weeks go by without surprises, let it act: `FIREBREAK_ACTS=yes`.

Settings go in `cdk.json`, under `settings`. A name it doesn't know stops it: a limit with a typo isn't a limit.

| Setting | What for | By default |
|---|---|---|
| `FIREBREAK_ACTS` | `yes`, and it cuts by itself when it is sure | `no` |
| `FIREBREAK_PROTECTED` | users and roles that only a person may cut: the emergency one, the one that takes payments | nobody |
| `FIREBREAK_SPARED` | ARNs that can still work on identities during a freeze | nobody |
| `FIREBREAK_PER_HOUR` | how many people it may cut in an hour before asking | `5` |
| `FIREBREAK_PARTNERS` | accounts that may be trusted without it being a sign | none |
| `FIREBREAK_DECOYS` | keys left as bait. Using one is enough to be cut | none |
| `FIREBREAK_TRAIL` | bucket with the trail, to learn what is usual before starting | none: it learns as it goes |
| `FIREBREAK_TRAIL_PREFIX` | the folder of the trail inside that bucket, if it has one | none |
| `FIREBREAK_LEARN_DAYS` | how much of it to read | `8` |
| `FIREBREAK_REGIONS` | regions to read from that bucket | `us-east-1` |
| `FIREBREAK_MODEL` | a Claude model that explains each case. It is paid | none |

The key for the model goes in a secret of the home account, and its ARN in `-c model_key=arn:aws:secretsmanager:…`.

Learning takes a while: on a laptop it reads between 40,000 and 110,000 records a minute, and a small machine will read fewer.
In the meantime the queue keeps what arrives.

If the bucket with the trail lives in another account, that account has to let `firebreak-worker` read it.

## Five alarms about Firebreak itself

It has been silent for five minutes. Records wait more than a minute. They arrive two minutes late. One could not be processed.
It couldn't tell anybody. All of them go to the same topic as the cases.

## Taking it away

`cdk destroy` in the opposite order. The ledger stays: its lines are locked for a year.
