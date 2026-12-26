"""The door of the emulated account.

moto answers like AWS does; this adds what moto leaves out and the whole experiment depends on, each with its own test in
tests/test_lab.py:

- the CloudTrail record of each call, and silence when the trail is switched off;
- keys that stop working when they are deactivated;
- the policy conditions that end a session, and the policy above the account;
- roles that trust «anybody in this account»;
- the time a cut takes to reach each service, which is what decides who wins.
"""

from __future__ import annotations

import io
import json
import os
import random
import uuid
import zipfile
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatchcase
from typing import Any

for _name in [n for n in os.environ if n.startswith("AWS_")]:
    del os.environ[_name]
os.environ.update(
    AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_EC2_METADATA_DISABLED="true",
    AWS_DEFAULT_REGION="us-east-1", MOTO_ALLOW_NONEXISTENT_REGION="true",
)  # fmt: skip

import boto3  # noqa: E402
from botocore.config import Config  # noqa: E402
from botocore.credentials import Credentials  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402
from moto import mock_aws  # noqa: E402
from moto.core.authorization import enable_iam_authentication  # noqa: E402
from moto.iam import access_control, iam_backends  # noqa: E402
from moto.iam.models import AWSManagedPolicy, aws_managed_policies_data  # noqa: E402
from moto.moto_api._internal import mock_random  # noqa: E402

ACCOUNT = "123456789012"
QUIET = Config(retries={"max_attempts": 0}, parameter_validation=False)
_SESSION = boto3.Session()  # one, so that botocore reads the description of each service a single time
_ADMIN = json.loads(aws_managed_policies_data)["AdministratorAccess"]  # moto can load all of AWS's own policies, slowly: one will do
_CLIENTS: dict[tuple[str, str], Any] = {}
OBJECTS = 200
DATA_EVENTS = {"GetObject", "PutObject", "DeleteObject", "DeleteObjects", "CopyObject", "HeadObject", "Invoke"}


# Seconds until the last call that still went through, median of 1,200 measurements each, new connection per request:
# «We revoked AWS credentials 410 times», AWS Builder Center, 28 November 2026.
MEASURED = {"iam": 9, "sts": 44, "s3": 487, "ec2": 295, "lambda": 279}
UNMEASURED = 295  # the services that study didn't try: assumed as slow as EC2
SLOWEST = {"iam": 74, "sts": 311, "s3": 615, "ec2": 480, "lambda": 291, "secretsmanager": 646, "cloudtrail": 646}  # the worst of them all
AT_ONCE: Mapping[str, float] = {}


class Denied(Exception):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(slots=True)
class Keys:
    id: str
    secret: str
    token: str = ""
    user: str = ""
    user_id: str = ""
    role: str = ""
    principal: str = ""  # what aws:userid says
    session: str = ""
    issued: datetime | None = None  # only temporary credentials have one
    behind: Keys | None = None  # moto doesn't know session tokens of users: these are the keys it is shown instead


@dataclass(slots=True)
class _Now:
    keys: Keys | None = None
    account: Any = None


_now = _Now()
_permitted = access_control.IAMPolicyStatement.is_action_permitted


def _with_conditions(self: Any, action: str, resource: str = "*", *args: Any, **kwargs: Any) -> Any:
    """moto denies whenever it can't check a condition. For the two that end a session, check them for real."""
    if self._statement.get("Principal") and args and args[0]:
        return _trusts(self._statement, args[0])
    condition = self._statement.get("Condition") or {}
    keys = _now.keys
    if keys is None or self._statement.get("Effect") != "Deny":
        return _permitted(self, action, resource, *args, **kwargs)
    who, since = keys.role or keys.user, []
    for operator, body in condition.items():
        for name, said in body.items():
            wanted = said if isinstance(said, list) else [said]
            if (operator, name) == ("StringEquals", "aws:userid"):
                holds, item = keys.principal in wanted, keys.principal
            elif (operator, name) == ("DateLessThan", "aws:TokenIssueTime"):
                limit = datetime.fromisoformat(wanted[0].replace("Z", "+00:00"))
                holds, item = keys.issued is not None and keys.issued < limit, wanted[0]
            else:
                raise NotImplementedError(f"the lab doesn't know the condition {operator} {name}")
            if not holds:
                return access_control.PermissionResult.NEUTRAL
            since.append(item)
    if not all(_now.account.reached((who, item), action.split(":")[0]) for item in since or ["*"]):
        return access_control.PermissionResult.NEUTRAL
    bare = access_control.IAMPolicyStatement({k: v for k, v in self._statement.items() if k != "Condition"})
    return _permitted(bare, action, resource, *args, **kwargs)


def _trusts(statement: dict[str, Any], principal: str) -> Any:
    """Who may assume a role. moto wants the exact ARN, and takes «somebody else may» as «you may not»."""
    said = statement["Principal"]
    named = said.get("AWS", []) if isinstance(said, dict) else said
    named = named if isinstance(named, list) else [named]
    if not {"*", principal, f"arn:aws:iam::{principal.split(':')[4]}:root"} & set(named):
        return access_control.PermissionResult.NEUTRAL
    return access_control.PermissionResult.DENIED if statement["Effect"] == "Deny" else access_control.PermissionResult.PERMITTED


def _lower(name: str) -> str:
    return "dBSnapshotIdentifier" if name == "DBSnapshotIdentifier" else name[:1].lower() + name[1:]


def _shape(service: str, value: Any, name: str = "") -> Any:
    """How CloudTrail writes a request, as seen in real records (tests/test_lab.py compares them)."""
    if name in ("secretAccessKey", "sessionToken", "secretString", "zipFile", "body", "SSECustomerKey", "SSECustomerKeyMD5"):
        return None
    if isinstance(value, dict):
        if service == "s3":
            top = {"Bucket": "bucketName", "Key": "key", "SSECustomerAlgorithm": "x-amz-server-side-encryption-customer-algorithm"}
            return {top.get(k, k): _shape("s3 inside", v) for k, v in value.items() if k != "Body"}
        if service == "s3 inside":
            return {k: _shape(service, v) for k, v in value.items()}
        out = {_lower(k): _shape(service, v, _lower(k)) for k, v in value.items()}
        return {k: v for k, v in out.items() if v is not None}
    if isinstance(value, (list, tuple)):
        items = [_shape(service, v) for v in value]
        return {"items": items} if service == "ec2" else items
    if isinstance(value, datetime):
        return value.isoformat()
    return value if isinstance(value, (str, int, float, bool)) or value is None else str(value)


@dataclass(slots=True)
class Loot:
    """What an attacker got away with. It is what the whole experiment measures."""

    objects: dict[str, datetime] = field(default_factory=dict)
    secrets: dict[str, datetime] = field(default_factory=dict)
    copies: dict[str, datetime] = field(default_factory=dict)
    machines: dict[str, datetime] = field(default_factory=dict)
    locked: dict[str, datetime] = field(default_factory=dict)
    hands: list[Person] = field(default_factory=list)  # every credential it got hold of
    last: datetime | None = None  # the last thing that worked

    def count(self, name: str, params: dict[str, Any], answer: dict[str, Any], when: datetime) -> None:
        self.last = when
        if name == "GetObject":
            self.objects.setdefault(params["Key"], when)
        elif name == "GetSecretValue":
            self.secrets.setdefault(params["SecretId"], when)
        elif name == "BatchGetSecretValue":
            for one in answer.get("SecretValues", []):
                self.secrets.setdefault(one["Name"], when)
        elif name == "ModifySnapshotAttribute":
            self.copies.setdefault(params["SnapshotId"], when)
        elif name == "RunInstances":
            for one in answer.get("Instances", []):
                self.machines.setdefault(one["InstanceId"], when)
        elif name == "PutObject" and params.get("SSECustomerKey"):
            self.locked.setdefault(params["Key"], when)


class Account:
    def __init__(
        self, seed: int = 7, start: datetime = datetime(2026, 3, 2, 8, tzinfo=UTC), data_events: bool = False,
        slow: Mapping[str, float] = AT_ONCE, story: str = "",
    ) -> None:  # fmt: skip
        self.random = random.Random(f"{seed} {story}")  # same people and keys in every story, but not the same calls
        self.clock = start
        self.data_events = data_events
        self.keys: dict[str, Keys] = {}
        self.slow = slow
        self.inactive: dict[str, datetime] = {}
        self.since: dict[tuple[str, str], datetime] = {}  # (who, what of theirs) → when it was forbidden
        self.above: list[dict[str, Any]] = []  # the policy over the account, if there is an organization
        self.recording = True
        self.requests: list[str] = []  # the number AWS gives each call, whether it worked or not
        self.functions: dict[str, str] = {}
        self.listeners: list[Callable[[dict[str, Any]], None]] = []
        self.blocked = 0
        mock_random.seed(seed)

    # --- Opening and closing --------------------------------------------------------------------------------------------------

    @classmethod
    @contextmanager
    def open(cls, **options: Any) -> Iterator[Account]:
        if _now.account is not None:
            raise RuntimeError("one account at a time: moto keeps a single world")
        access_control.IAMPolicyStatement.is_action_permitted = _with_conditions
        try:
            with mock_aws():
                account = _now.account = cls(**options)
                account._furnish()
                with enable_iam_authentication():
                    yield account
        finally:
            access_control.IAMPolicyStatement.is_action_permitted = _permitted
            _now.keys = _now.account = None

    def _root(self, service: str) -> Any:
        return self._make(service, "us-east-1", Keys("AKIAROOT", "lab"))

    def _make(self, service: str, region: str, keys: Keys) -> Any:
        """One client per service, whoever calls: making one takes longer than a hundred calls."""
        if (service, region) not in _CLIENTS:
            _CLIENTS[service, region] = _SESSION.client(service, region, config=QUIET, aws_access_key_id="-", aws_secret_access_key="-")
        client = _CLIENTS[service, region]
        client._request_signer._credentials = Credentials(keys.id, keys.secret, keys.token or None)
        return client

    def _furnish(self) -> None:
        """The company: who works there, what they may do and what is worth stealing."""
        iam, s3 = self._root("iam"), self._root("s3")

        def allow(*actions: str) -> str:
            return json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": list(actions), "Resource": "*"}]})

        def trust(who: str) -> str:
            body = {"AWS": f"arn:aws:iam::{ACCOUNT}:root"} if who == "us" else {"Service": who}
            return json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": body, "Action": "sts:AssumeRole"}]})

        admin = AWSManagedPolicy.from_data("AdministratorAccess", ACCOUNT, "us-east-1", _ADMIN)
        iam_backends[ACCOUNT]["aws"].managed_policies[admin.arn] = admin
        users = {
            "maria": ["*"],  # runs the platform
            "jonas": ["ec2:*", "s3:*", "lambda:*", "logs:*", "iam:List*", "iam:Get*", "sts:*", "secretsmanager:*"],
            "priya": ["s3:*", "ec2:*", "sts:*", "secretsmanager:GetSecretValue"],  # data
            "backup": ["ec2:Describe*", "ec2:CreateSnapshot", "ec2:DeleteSnapshot", "s3:List*", "s3:GetObject"],
            "rag-test": [
                "s3:List*",
                "s3:Get*",
                "lambda:*",
                "ec2:Describe*",
                "iam:List*",
                "iam:Get*",
                "secretsmanager:*",
                "sts:*",
                "cloudtrail:Describe*",
            ],
        }
        for name, actions in users.items():
            made = iam.create_user(UserName=name)["User"]
            iam.put_user_policy(UserName=name, PolicyName="work", PolicyDocument=allow(*actions))
            key = iam.create_access_key(UserName=name)["AccessKey"]
            self.keys[name] = Keys(key["AccessKeyId"], key["SecretAccessKey"], user=name, user_id=made["UserId"], principal=made["UserId"])
        roles = {
            "deploy": (
                ["lambda:*", "s3:*", "ec2:*", "iam:Get*", "iam:List*", "iam:PassRole", "logs:*", "cloudtrail:Describe*", "sts:AssumeRole"], "us",
            ),
            "reports": (["s3:Get*", "s3:List*", "secretsmanager:GetSecretValue"], "us"),
            "support": (["ec2:*", "s3:*", "iam:*", "secretsmanager:*", "cloudtrail:*", "sts:AssumeRole"], "us"),
            "ec2-init-role": (["*"], "lambda.amazonaws.com"),  # too much for a function, and very common
            "web": (["s3:GetObject", "s3:ListBucket", "secretsmanager:GetSecretValue"], "ec2.amazonaws.com"),
            "firebreak": (["*"], "lambda.amazonaws.com"),
        }  # fmt: skip
        for name, (actions, who) in roles.items():
            iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust(who))
            iam.put_role_policy(RoleName=name, PolicyName="work", PolicyDocument=allow(*actions))
        for bucket in ("clients", "models", "trail-records"):
            s3.create_bucket(Bucket=bucket)
        for n in range(OBJECTS):
            s3.put_object(Bucket="clients", Key=f"2026/{n:04d}.json", Body=b"{}")
        secrets = self._root("secretsmanager")
        for n in range(24):
            secrets.create_secret(Name=f"app/{n:02d}", SecretString="not a real one")
        code = io.BytesIO()
        with zipfile.ZipFile(code, "w") as file:
            file.writestr("main.py", "def handler(event, context): ...")
        self._root("lambda").create_function(
            FunctionName="ec2-init", Runtime="python3.12", Handler="main.handler", Code={"ZipFile": code.getvalue()},
            Role=f"arn:aws:iam::{ACCOUNT}:role/ec2-init-role",
        )  # fmt: skip
        self.functions["ec2-init"] = "ec2-init-role"
        ec2 = self._root("ec2")
        volume = ec2.create_volume(AvailabilityZone="us-east-1a", Size=8)["VolumeId"]
        self.snapshot = ec2.create_snapshot(VolumeId=volume)["SnapshotId"]
        trail = self._root("cloudtrail")
        s3.put_bucket_policy(Bucket="trail-records", Policy="{}")
        trail.create_trail(Name="main", S3BucketName="trail-records")
        trail.start_logging(Name="main")

    # --- Calls ----------------------------------------------------------------------------------------------------------------

    def call(self, keys: Keys, ip: str, agent: str, region: str, what: str, params: dict[str, Any]) -> dict[str, Any]:
        service, operation = what.split(".")
        client = self._make(service, region, keys.behind or keys)
        name = client.meta.method_to_api_mapping[operation]
        off = self.inactive.get(keys.id)
        if off is not None and (name == "CreateAccessKey" or self.clock >= off + self._delay(service)):
            self.blocked += 1  # making a new key with a dead one is the one thing AWS already stops at once
            raise Denied("InvalidClientTokenId", "The security token included in the request is invalid")  # not even recorded
        _now.keys = keys
        error, answer = None, {}
        try:
            if self._forbidden_above(keys, service, name, params):
                raise ClientError({"Error": {"Code": "AccessDenied", "Message": "explicit deny in a service control policy"}}, name)
            answer = getattr(client, operation)(**_understood(name, params))
        except ClientError as problem:
            error = Denied(problem.response["Error"]["Code"], problem.response["Error"].get("Message", ""))
        finally:
            _now.keys = None
        answer.pop("ResponseMetadata", None)
        if answer and name in ("GetFederationToken", "GetSessionToken"):  # moto gives everybody the same one
            answer["Credentials"]["AccessKeyId"] = "ASIA" + "".join(self.random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", k=16))
        request_id = str(uuid.UUID(int=self.random.getrandbits(128)))
        self.requests.append(request_id)
        self.record(keys, ip, agent, region, service, name, params, answer, error, request_id)
        if error is not None:
            self.blocked += error.code in ("AccessDenied", "UnauthorizedOperation", "AccessDeniedException")
            raise error
        self._remember(keys, service, name, params, answer)
        return {**answer, "_request": request_id}

    def _delay(self, service: str) -> timedelta:
        return timedelta(seconds=self.slow.get(service, UNMEASURED) if self.slow else 0)

    def reached(self, what: tuple[str, str], service: str) -> bool:
        """Has the news arrived at that service?"""
        return self.clock >= self.since.get(what, self.clock) + self._delay(service)

    def _remember(self, keys: Keys, service: str, name: str, params: dict[str, Any], answer: dict[str, Any]) -> None:
        who = params.get("UserName") or params.get("RoleName") or ""
        if name == "UpdateAccessKey" and params["Status"] == "Active":
            self.inactive.pop(params["AccessKeyId"], None)
        elif name in ("UpdateAccessKey", "DeleteAccessKey"):
            self.inactive.setdefault(params["AccessKeyId"], self.clock)
        elif name in ("PutUserPolicy", "PutRolePolicy"):
            now = {(who, item) for item in _forbids(json.loads(params["PolicyDocument"]).get("Statement", []))}
            self.since = {k: v for k, v in self.since.items() if k[0] != who or k in now}
            for item in now:
                self.since.setdefault(item, self.clock)
        elif name in ("DeleteUserPolicy", "DeleteRolePolicy"):
            self.since = {k: v for k, v in self.since.items() if k[0] != who}
        elif name == "StartLogging":
            self.recording = True

    # --- Above the account ----------------------------------------------------------------------------------------------------

    def organize(self, content: str) -> _Organizations:
        """From here on there is somebody above: a management account this one can't touch."""
        organization = _Organizations(self)
        organization.update_policy("p-firebreak", content)
        return organization

    def _forbidden_above(self, keys: Keys, service: str, name: str, params: dict[str, Any]) -> bool:
        me = f"arn:aws:iam::{ACCOUNT}:" + (f"role/{keys.role}" if keys.role else f"user/{keys.user}")
        on = f"arn:aws:iam::{ACCOUNT}:role/{params.get('RoleName', '')}"
        for statement in self.above:
            actions, target = statement["Action"], statement["Resource"]
            if not any(fnmatchcase(f"{service}:{name}", a) for a in ([actions] if isinstance(actions, str) else actions)):
                continue
            if target != "*" and not fnmatchcase(on, target):
                continue
            ((operator, body),) = statement["Condition"].items()
            ((key, wanted),) = body.items()
            mine = {"aws:PrincipalArn": me, "aws:userid": keys.principal}[key]
            listed = any(fnmatchcase(mine, w) if operator == "ArnNotLike" else mine == w for w in wanted)
            if listed == (operator == "ArnNotLike"):
                continue
            if self.reached(("above", statement["Sid"] + (mine if operator != "ArnNotLike" else "")), service):
                return True
        return False

    def session(self, keys: Keys, name: str, answer: dict[str, Any]) -> Keys:
        """The credentials STS just gave."""
        given = answer["Credentials"]
        new = Keys(given["AccessKeyId"], given["SecretAccessKey"], given["SessionToken"], issued=self.clock, session=name)
        if "AssumedRoleUser" in answer:
            new.role, new.principal = answer["AssumedRoleUser"]["Arn"].split("/")[1], answer["AssumedRoleUser"]["AssumedRoleId"]
        else:
            new.behind, new.user, new.user_id = keys.behind or keys, keys.user, keys.user_id
            new.principal = f"{ACCOUNT}:{name}" if "FederatedUser" in answer else keys.principal
        return new

    def made_key(self, answer: dict[str, Any]) -> Keys:
        key = answer["AccessKey"]
        user = self._root("iam").get_user  # moto needs the id of the user, not the caller's permission
        with _as_nobody():
            user_id = user(UserName=key["UserName"])["User"]["UserId"]
        return Keys(key["AccessKeyId"], key["SecretAccessKey"], user=key["UserName"], user_id=user_id, principal=user_id)

    def runs_as(self, function: str) -> Keys:
        """What the code of a function finds in its environment."""
        return self._as_service(self.functions[function], function)

    def firebreak(self) -> Keys:
        return self._as_service("firebreak", "firebreak")

    def _as_service(self, role: str, function: str) -> Keys:
        with _as_nobody():
            answer = self._root("sts").assume_role(RoleArn=f"arn:aws:iam::{ACCOUNT}:role/{role}", RoleSessionName=function)
        return self.session(Keys("", ""), function, answer)

    def visit(self, role: str, stranger: str, name: str, ip: str) -> Keys | None:
        """Somebody from another account comes in, if that role lets them. What CloudTrail shows is the visit, not their key."""
        with _as_nobody():
            trusts = self._root("iam").get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]
            if not any(stranger in json.dumps(s) and s["Effect"] == "Allow" for s in trusts["Statement"]):
                return None
            arn = f"arn:aws:iam::{ACCOUNT}:role/{role}"
            answer = self._root("sts").assume_role(RoleArn=arn, RoleSessionName=name)
        answer.pop("ResponseMetadata")
        keys = self.session(Keys("", ""), name, answer)
        who = {"type": "AWSAccount", "principalId": f"AIDASTRANGER:{name}", "accountId": stranger}
        params = {"RoleArn": arn, "RoleSessionName": name}
        self.record(Keys("", ""), ip, "aws-cli/2.31.0", "us-east-1", "sts", "AssumeRole", params, answer, None, name, who)
        return keys

    # --- The record -----------------------------------------------------------------------------------------------------------

    def record(
        self, keys: Keys, ip: str, agent: str, region: str, service: str, name: str, params: dict[str, Any],
        answer: dict[str, Any], error: Denied | None, request_id: str, who: dict[str, Any] | None = None,
    ) -> None:  # fmt: skip
        if name in DATA_EVENTS and not self.data_events:
            return  # recording these costs extra, and most accounts don't
        if not self.recording and name != "StartLogging":
            return  # without a trail, EventBridge gets nothing either
        if name == "StopLogging" and error is None:
            self.recording = False
        reads = name.startswith(("Get", "List", "Describe", "Head", "BatchGet"))
        written = {
            "eventVersion": "1.10", "userIdentity": who or self._identity(keys), "eventTime": f"{self.clock:%Y-%m-%dT%H:%M:%SZ}",
            "eventSource": f"{service}.amazonaws.com", "eventName": name + _VERSIONS.get(f"{service}.{name}", ""), "awsRegion": region,
            "sourceIPAddress": ip, "userAgent": agent, "requestParameters": _shape(service, params) or None,
            "responseElements": None if error or (reads and service != "sts") else (_shape(service, answer) or None),
            "requestID": request_id, "eventID": str(uuid.UUID(int=self.random.getrandbits(128))), "readOnly": reads,
            "eventType": "AwsApiCall", "managementEvent": name not in DATA_EVENTS, "recipientAccountId": ACCOUNT,
            "eventCategory": "Data" if name in DATA_EVENTS else "Management",
        }  # fmt: skip
        if error is not None:
            written["errorCode"], written["errorMessage"] = error.code, str(error)[:200]
        for listener in self.listeners:
            listener(written)

    def _identity(self, keys: Keys) -> dict[str, Any]:
        base = {"principalId": keys.principal, "accountId": ACCOUNT, "accessKeyId": keys.id}
        if keys.role:
            role_id = keys.principal.split(":")[0]
            role, me = f"arn:aws:iam::{ACCOUNT}:role/{keys.role}", f"arn:aws:sts::{ACCOUNT}:assumed-role/{keys.role}/{keys.session}"
            issuer = {"type": "Role", "principalId": role_id, "arn": role, "accountId": ACCOUNT, "userName": keys.role}
            context = {"sessionIssuer": issuer, "attributes": {"mfaAuthenticated": "false"}}
            return {"type": "AssumedRole", **base, "arn": me, "sessionContext": context}
        if keys.principal.startswith(f"{ACCOUNT}:"):
            return {"type": "FederatedUser", **base, "arn": f"arn:aws:sts::{ACCOUNT}:federated-user/{keys.session}"}
        return {"type": "IAMUser", **base, "arn": f"arn:aws:iam::{ACCOUNT}:user/{keys.user}", "userName": keys.user}


_VERSIONS = {"lambda.UpdateFunctionCode": "20150331v2", "lambda.UpdateFunctionConfiguration": "20150331v2", "lambda.AddPermission": "20150331v2"}


# Without these, the answer is every public image and disk there is.
_OURS: dict[str, dict[str, Any]] = {
    "ec2.describe_snapshots": {"OwnerIds": ["self"]}, "ec2.describe_images": {"Owners": ["self"]}, "iam.list_policies": {"Scope": "Local"},
}  # fmt: skip


def _understood(name: str, params: dict[str, Any]) -> dict[str, Any]:
    """moto says yes to this way of sharing a disk, and doesn't share it. The other way it does."""
    if name != "ModifySnapshotAttribute" or "CreateVolumePermission" not in params:
        return params
    ((way, who),) = params["CreateVolumePermission"].items()
    named = {"UserIds": [x["UserId"] for x in who if "UserId" in x], "GroupNames": [x["Group"] for x in who if "Group" in x]}
    said = {"SnapshotId": params["SnapshotId"], "Attribute": "createVolumePermission", "OperationType": way.lower()}
    return {**said, **{k: v for k, v in named.items() if v}}


def _forbids(statements: list[dict[str, Any]]) -> Iterator[str]:
    """Each thing a policy denies, on its own: a list that grows doesn't start over for those already on it."""
    for statement in statements:
        if statement.get("Effect") != "Deny":
            continue
        for body in (statement.get("Condition") or {"": {"": "*"}}).values():
            for wanted in body.values():
                yield from wanted if isinstance(wanted, list) else [wanted]


class _Organizations:
    """The two calls Firebreak makes to AWS Organizations. moto has them, but nothing there enforces the policy."""

    def __init__(self, account: Account) -> None:
        self.account, self.content = account, ""

    def describe_policy(self, PolicyId: str) -> dict[str, Any]:  # noqa: N803
        return {"Policy": {"Content": self.content}}

    def update_policy(self, PolicyId: str, Content: str) -> None:  # noqa: N803
        self.content, account = Content, self.account
        account.above = json.loads(Content)["Statement"]
        cut = (s["Sid"] + who for s in account.above if s["Sid"] in ("Whole", "Sessions", "Chains") for who in _forbids([s]))
        now = {("above", x) for x in (*(s["Sid"] for s in account.above), *cut)}
        first = not any(k[0] == "above" for k in account.since)
        account.since = {k: v for k, v in account.since.items() if k[0] != "above" or k in now}
        for item in now:
            account.since.setdefault(item, account.clock - timedelta(days=1) if first else account.clock)


@contextmanager
def _as_nobody() -> Iterator[None]:
    from moto.core.authorization import disable_iam_authentication

    with disable_iam_authentication():
        yield


@dataclass(slots=True)
class Person:
    """Somebody with credentials, at a place, using a program."""

    account: Account
    keys: Keys
    ip: str
    agent: str = "aws-cli/2.31.0"
    region: str = "us-east-1"
    loot: Loot | None = None

    def __post_init__(self) -> None:
        if self.loot is not None:
            self.loot.hands.append(self)

    def __call__(self, what: str, **params: Any) -> dict[str, Any]:
        answer = self.account.call(self.keys, self.ip, self.agent, self.region, what, params)
        if self.loot is not None:
            name = "".join(part.title() for part in what.split(".")[1].split("_"))
            self.loot.count(name, params, answer, self.account.clock)
        return answer

    def try_(self, what: str, **params: Any) -> dict[str, Any] | None:
        try:
            return self(what, **(params or _OURS.get(what, {})))
        except Denied:
            return None

    def with_(self, keys: Keys, **changes: Any) -> Person:
        return Person(self.account, keys, **{"ip": self.ip, "agent": self.agent, "region": self.region, "loot": self.loot, **changes})

    def assume(self, role: str, name: str, **changes: Any) -> Person:
        answer = self("sts.assume_role", RoleArn=f"arn:aws:iam::{ACCOUNT}:role/{role}", RoleSessionName=name)
        return self.with_(self.account.session(self.keys, name, answer), **changes)

    def alive(self) -> bool:
        """Can these credentials still do anything at all?"""
        listeners, self.account.listeners = self.account.listeners, []
        loot, self.loot = self.loot, None
        try:
            tries = ("s3.list_buckets", "iam.list_users", "ec2.describe_instances", "secretsmanager.list_secrets", "lambda.list_functions")
            return any(self.try_(what) is not None for what in tries)
        finally:
            self.account.listeners, self.loot = listeners, loot


def later(account: Account, seconds: float) -> None:
    account.clock += timedelta(seconds=seconds)
