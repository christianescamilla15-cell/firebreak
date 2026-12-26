from __future__ import annotations

import itertools
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from hypothesis import settings

settings.register_profile("deep", max_examples=3000, deadline=None)  # pytest --hypothesis-profile=deep
settings.register_profile("usual", deadline=None)
settings.load_profile("usual")

START = datetime(2026, 3, 2, 8, tzinfo=UTC)
ACCOUNT = "123456789012"
DATA = Path(__file__).parent / "data"
_numbers = itertools.count(1)

Make = Callable[..., dict[str, Any]]


def record(
    name: str, minute: float = 0, key: str = "AKIATHIEF", user: str = "rag-test", role: str = "", session: str = "s", service: str = "iam",
    request: Any = None, answer: Any = None, error: str = "", ip: str = "185.220.101.7", agent: str = "aws-cli/2.31.0", **more: Any,
) -> dict[str, Any]:  # fmt: skip
    if role:
        who = {"type": "AssumedRole", "principalId": f"AROA{role.upper()}:{session}", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{session}",
               "sessionContext": {"sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::{ACCOUNT}:role/{role}", "userName": role}}}  # fmt: skip
    else:
        who = {"type": "IAMUser", "principalId": f"AIDA{user.upper()}", "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}", "userName": user}
    out = {
        "eventTime": f"{START + timedelta(minutes=minute):%Y-%m-%dT%H:%M:%SZ}", "eventSource": f"{service}.amazonaws.com", "eventName": name,
        "eventID": f"id-{next(_numbers)}", "awsRegion": "us-east-1", "sourceIPAddress": ip, "userAgent": agent,
        "userIdentity": {**who, "accountId": ACCOUNT, "accessKeyId": key}, "requestParameters": request, "responseElements": answer,
        "recipientAccountId": ACCOUNT, "requestID": f"req-{next(_numbers)}",
    }  # fmt: skip
    if error:
        out["errorCode"] = error
    return {**out, **more}


def new_user(made: str, **more: Any) -> dict[str, Any]:
    return record("CreateUser", request={"userName": made}, answer={"user": {"userName": made}}, **more)


def new_key(owner: str, made: str, **more: Any) -> dict[str, Any]:
    return record("CreateAccessKey", request={"userName": owner}, answer={"accessKey": {"accessKeyId": made, "userName": owner}}, **more)


def assume(into: str, gives: str, session: str = "s", **more: Any) -> dict[str, Any]:
    arn = f"arn:aws:sts::{ACCOUNT}:assumed-role/{into}/{session}"
    answer = {"credentials": {"accessKeyId": gives}, "assumedRoleUser": {"arn": arn, "assumedRoleId": f"AROA{into.upper()}:{session}"}}
    asks = {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/{into}", "roleSessionName": session}
    return record("AssumeRole", service="sts", request=asks, answer=answer, **more)


def stratus(name: str) -> list[dict[str, Any]]:
    """Real records of real attacks, published by DataDog (Apache-2.0)."""
    return sorted(json.loads((DATA / "stratus" / f"{name}.json").read_text(encoding="utf-8")), key=lambda r: r["eventTime"])


@pytest.fixture
def now() -> datetime:
    return START
