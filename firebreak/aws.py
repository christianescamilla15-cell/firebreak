"""The wires: where records come from, where the ledger is kept, who gets told, and with what hands it cuts."""

from __future__ import annotations

import gzip
import json
from collections.abc import Callable, Iterable, Iterator
from datetime import date, datetime, timedelta
from typing import Any

from .ledger import Ledger, Line
from .respond import Aws

RECENT = 5000  # lines of the ledger a new Firebreak reads: days of the busiest account


def once(session: Any, requests: set[str], home: str = "us-east-1") -> Aws:
    """Clients that never repeat a request by themselves, and write down the number AWS gives to each one.

    That number is how a cut of ours is told from a cut by somebody holding our role. A hidden second try would be a
    request nobody knows about.
    """
    from botocore.config import Config

    config = Config(retries={"total_max_attempts": 1}, connect_timeout=3, read_timeout=10, user_agent_extra="firebreak")
    known: dict[tuple[str, str], Any] = {}

    def note(parsed: dict[str, Any], **_: Any) -> None:
        if number := parsed.get("ResponseMetadata", {}).get("RequestId"):
            requests.add(number)

    def client(service: str, region: str = "") -> Any:
        key = (service, region or home)
        if key not in known:
            known[key] = session.client(service, region_name=key[1], config=config)
            known[key].meta.events.register("after-call", note)
        return known[key]

    return client


class S3Ledger(Ledger):
    """An object per line. The bucket keeps them locked, and AWS refuses to write the same line twice: if two copies of
    Firebreak are ever running, one of them finds out here and stops."""

    def __init__(self, s3: Any, bucket: str, prefix: str = "ledger/") -> None:
        self.s3, self.bucket, self.prefix = s3, bucket, prefix
        pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
        names = [x["Key"] for page in pages for x in page.get("Contents", ())]
        recent = names[-RECENT:]
        super().__init__((json.loads(s3.get_object(Bucket=bucket, Key=name)["Body"].read()) for name in recent), whole=recent == names)

    def _name(self, n: int) -> str:
        return f"{self.prefix}{n:012d}.json"

    def _keep(self, line: Line) -> None:
        body = json.dumps(line, ensure_ascii=False).encode()
        self.s3.put_object(Bucket=self.bucket, Key=self._name(line["n"]), Body=body, ContentType="application/json", IfNoneMatch="*")


class Queue:
    def __init__(self, sqs: Any, url: str) -> None:
        self.sqs, self.url = sqs, url

    def turn(self, wait: int, take: Callable[[Any, str], None]) -> int:
        """Up to ten messages. Each one is deleted once it has been dealt with, and not before."""
        answer = self.sqs.receive_message(QueueUrl=self.url, MaxNumberOfMessages=10, WaitTimeSeconds=wait, MessageSystemAttributeNames=["SenderId"])
        messages = answer.get("Messages", ())
        for message in messages:
            try:
                body = json.loads(message["Body"])
            except ValueError:
                body = message["Body"]
            take(body, message.get("Attributes", {}).get("SenderId", ""))
            self.sqs.delete_message(QueueUrl=self.url, ReceiptHandle=message["ReceiptHandle"])
        return len(messages)


def trail(s3: Any, bucket: str, account: str, regions: Iterable[str], now: datetime, days: int, prefix: str = "") -> Iterator[Any]:
    """The records CloudTrail left in S3 in the last few days, a day at a time and in order."""
    for back in range(days, -1, -1):
        day: date = (now - timedelta(days=back)).date()
        found: list[Any] = []
        for region in regions:
            folder = f"{prefix}AWSLogs/{account}/CloudTrail/{region}/{day:%Y/%m/%d}/"
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=folder):
                for item in page.get("Contents", ()):
                    body = gzip.decompress(s3.get_object(Bucket=bucket, Key=item["Key"])["Body"].read())
                    found += json.loads(body)["Records"]
        yield from sorted(found, key=lambda r: str(r.get("eventTime")))
