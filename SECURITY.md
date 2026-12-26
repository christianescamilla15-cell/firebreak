# Security

## If you found a hole

[Tell me in private](https://github.com/christianescamilla15-cell/firebreak/security/advisories/new). Don't open an issue. You will
get an answer within three days, and your name in the notice if you want it.

The most useful is something that runs: another attack in `lab/attacks.py`, or a test that fails.

**Counts as a hole:** keeping a way in after the last cut, making it cut somebody who isn't in the case, getting past the limit of
people an hour, answering for somebody else, changing the ledger without `firebreak check` noticing, or making the model decide something.

**Is already known:** what [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) says it doesn't stand up to.

## Versions

Only the latest one gets fixes. It has never run in a real account, and no security firm has reviewed it.
