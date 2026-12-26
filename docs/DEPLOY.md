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
| `FIREBREAK_MODEL` | a Claude model that explains each case, in Bedrock or at Anthropic. It is paid | none |

## If a model is going to explain the cases

The name of the model says where it is asked.

**In Amazon Bedrock**, `FIREBREAK_MODEL=global.anthropic.claude-opus-5-6`, or `us.` to stay in the United States. This is the
one to choose: it is called with the role Firebreak already has, so there is no key to keep, to renew or to be stolen. The
role may ask that model, and `claude-opus-4-8` when the first one declines to read a case, and nothing else.

- The home account needs access to both models.
- Claude Opus 5.6 only answers there if the account keeps prompts and answers for 30 days, unless AWS agrees otherwise
  ([why](https://platform.claude.com/docs/en/build-with-claude/claude-on-amazon-bedrock-legacy#data-retention)). That setting is for
  the whole account and region, one more reason for Firebreak to live alone in its own. Claude Opus 5.5 doesn't ask for it.
- If your organization closes regions with a policy, Bedrock will answer that it isn't authorized, because it sends each
  request to the region that has room. AWS explains
  [the exception](https://docs.aws.amazon.com/bedrock/latest/userguide/geographic-cross-region-inference.html), which goes by
  `bedrock:InferenceProfileArn` and opens those regions for nothing else.

**At Anthropic**, `FIREBREAK_MODEL=claude-opus-5-6`, with the key in a secret of the home account and its ARN in
`-c model_key=arn:aws:secretsmanager:…`.

Either way the model reads aliases, and if it doesn't answer, the report goes out without it.

## While it learns

Learning takes a while: on a laptop it reads between 40,000 and 110,000 records a minute, and a small machine will read fewer.
In the meantime the queue keeps what arrives.

If the bucket with the trail lives in another account, that account has to let `firebreak-worker` read it.

## Five alarms about Firebreak itself

It has been silent for five minutes. Records wait more than a minute. They arrive two minutes late. One could not be processed.
It couldn't tell anybody. All of them go to the same topic as the cases.

## Taking it away

`cdk destroy` in the opposite order. The ledger stays: its lines are locked for a year.
