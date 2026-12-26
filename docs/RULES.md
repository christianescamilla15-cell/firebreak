# Rules

Written by `firebreak rules`; a test fails if it falls behind.

| Rule | What it notices | Points | ATT&CK |
|---|---|---:|---|
| `decoy_key` | A key left as bait was used | 100 | [T1552](https://attack.mitre.org/techniques/T1552/) |
| `impostor` | Somebody is using Firebreak's own role | 100 | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| `attack_tool` | A tool made for attacking or hunting secrets | 50 | [T1580](https://attack.mitre.org/techniques/T1580/) |
| `cut_undone` | Somebody is undoing a cut | 50 | [T1562](https://attack.mitre.org/techniques/T1562/) |
| `door_opened` | A role now trusts somebody outside | 50 | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| `function_open` | Anybody can call this function | 50 | [T1546](https://attack.mitre.org/techniques/T1546/) |
| `leaving_home` | The account tried to leave the organization | 50 | [T1562](https://attack.mitre.org/techniques/T1562/) |
| `locked_for_ransom` | Files being locked, one after another | 50 | [T1486](https://attack.mitre.org/techniques/T1486/) |
| `machine_in_two_places` | The credentials of one machine, used from two places | 50 | [T1552.005](https://attack.mitre.org/techniques/T1552/005/) |
| `outside_authority` | A certificate authority of somebody's own was trusted | 50 | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| `root_used` | The account's root user did something | 50 | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| `secrets_swept` | Secret after secret | 50 | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| `shared_outside` | Data shared with somebody outside | 50 | [T1537](https://attack.mitre.org/techniques/T1537/) |
| `trail_silenced` | The record of what happens was switched off | 50 | [T1562.008](https://attack.mitre.org/techniques/T1562/008/) |
| `alarm_removed` | An alarm was taken down | 25 | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) |
| `all_powers` | Full control was handed out | 25 | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| `backdoor_admin` | New user, full control and a way in, all in a row | 25 | [T1136.003](https://attack.mitre.org/techniques/T1136/003/), [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| `expensive_machines` | Machines made for mining or for training models | 25 | [T1496](https://attack.mitre.org/techniques/T1496/) |
| `federation_token` | A federation token | 25 | [T1550.001](https://attack.mitre.org/techniques/T1550/001/) |
| `key_for_another` | A key made for somebody else | 25 | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| `lock_removed` | The lock against public buckets was removed | 25 | [T1562.007](https://attack.mitre.org/techniques/T1562/007/) |
| `login_without_mfa` | Console login without a second factor | 25 | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| `looking_around` | Many different questions in a few minutes | 25 | [T1580](https://attack.mitre.org/techniques/T1580/), [T1087.004](https://attack.mitre.org/techniques/T1087/004/) |
| `machine_after_machine` | From one machine to the next | 25 | [T1021.007](https://attack.mitre.org/techniques/T1021/007/) |
| `models_tried` | Trying one model after another | 25 | [T1496](https://attack.mitre.org/techniques/T1496/) |
| `models_unlocked` | Access to AI models was requested or accepted | 25 | [T1496](https://attack.mitre.org/techniques/T1496/) |
| `new_network` | From a network it had never used | 25 | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |
| `new_region` | In a region it had never used | 25 | [T1535](https://attack.mitre.org/techniques/T1535/) |
| `no_way_back` | The way back was removed | 25 | [T1490](https://attack.mitre.org/techniques/T1490/) |
| `open_to_world` | Remote access opened to the whole internet | 25 | [T1562.007](https://attack.mitre.org/techniques/T1562/007/) |
| `password_for_another` | A console password set for somebody else | 25 | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| `passwords_swept` | The Windows password of one machine after another | 25 | [T1552.005](https://attack.mitre.org/techniques/T1552/005/) |
| `records_expire` | The records will delete themselves soon | 25 | [T1562.008](https://attack.mitre.org/techniques/T1562/008/) |
| `role_after_role` | From role to role to role | 25 | [T1550.001](https://attack.mitre.org/techniques/T1550/001/) |
| `secrets_in_bulk` | Secrets by the batch | 25 | [T1555.006](https://attack.mitre.org/techniques/T1555/006/) |
| `serial_console` | The emergency console was switched on for the whole account | 25 | [T1021](https://attack.mitre.org/techniques/T1021/) |
| `startup_changed` | What an instance runs when it starts was changed | 25 | [T1059](https://attack.mitre.org/techniques/T1059/) |
| `startups_swept` | The startup scripts of one machine after another | 25 | [T1552.005](https://attack.mitre.org/techniques/T1552/005/) |
| `trying_doors` | Trying door after door | 25 | [T1580](https://attack.mitre.org/techniques/T1580/) |
| `function_changed` | A function's code, or what it loads, was changed | 10 | [T1525](https://attack.mitre.org/techniques/T1525/), [T1648](https://attack.mitre.org/techniques/T1648/) |
| `new_service` | A service it had never touched | 10 |  |
| `remote_command` | A command was run on machines from outside | 10 | [T1651](https://attack.mitre.org/techniques/T1651/) |
| `service_key` | A key for a single service | 10 | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| `user_created` | A new user | 10 | [T1136.003](https://attack.mitre.org/techniques/T1136/003/) |
