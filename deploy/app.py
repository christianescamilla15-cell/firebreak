"""Firebreak in three accounts, so that whoever steals one doesn't get the others.

  Home      where it runs: an account for security, with nothing else in it
  Watched   what it leaves in the account it looks after: a rule that sends the records, and one role
  Above     in the management account: one policy, and a role that can only write that one

`cdk synth` is enough to read it all; docs/DEPLOY.md says in what order it goes up.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import aws_cdk as cdk
from aws_cdk import aws_cloudwatch as cw
from aws_cdk import aws_cloudwatch_actions as cw_actions
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_ecs as ecs
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_logs as logs
from aws_cdk import aws_organizations as organizations
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_secretsmanager as secrets
from aws_cdk import aws_sns as sns
from aws_cdk import aws_sqs as sqs
from cdk_nag import AwsSolutionsChecks

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from firebreak.above import Above, Cuts
from firebreak.investigate import in_bedrock
from firebreak.respond import NEEDS

REGION = "us-east-1"  # where IAM, STS and the console tell what happens
WORKER, HANDS, ABOVE, BUS = "firebreak-worker", "firebreak", "firebreak-above", "firebreak"
MINUTE = cdk.Duration.minutes(1)


def role(account: str, name: str) -> str:
    return f"arn:aws:iam::{account}:role/{name}"


def accept(scope: Any, why: str, *rules: str) -> None:
    for rule in rules:
        cdk.Validations.of(scope).acknowledge(cdk.Acknowledgment(id=rule, reason=why))


class Home(cdk.Stack):
    def __init__(
        self,
        app: cdk.App,
        name: str,
        *,
        watched: str,
        management: str,
        policy: str,
        image: str,
        model_key: str,
        settings: dict[str, str],
        **more: Any,
    ) -> None:
        super().__init__(app, name, **more)
        key = kms.Key(self, "Key", enable_key_rotation=True, description="Firebreak: ledger and news")
        key.grant_encrypt_decrypt(iam.ServicePrincipal("cloudwatch.amazonaws.com"))  # or the alarms could not speak

        lost = sqs.Queue(self, "Lost", enforce_ssl=True, retention_period=cdk.Duration.days(14))
        dead = sqs.DeadLetterQueue(queue=lost, max_receive_count=5)
        work = {
            "enforce_ssl": True,
            "visibility_timeout": cdk.Duration.minutes(5),
            "retention_period": cdk.Duration.days(4),
            "dead_letter_queue": dead,
        }
        records, approvals = sqs.Queue(self, "Records", **work), sqs.Queue(self, "Approvals", **work)
        bus = events.EventBus(self, "Bus", event_bus_name=BUS)
        bus.add_to_resource_policy(iam.PolicyStatement(
            sid="TheWatchedAccount", actions=["events:PutEvents"], resources=[bus.event_bus_arn], principals=[iam.AccountPrincipal(watched)],
        ))  # fmt: skip
        events.Rule(self, "Arrive", event_bus=bus, event_pattern=events.EventPattern(account=[watched]), targets=[targets.SqsQueue(records)])

        topic = sns.Topic(self, "News", master_key=key, enforce_ssl=True)
        ledger = s3.Bucket(
            self, "Ledger", encryption=s3.BucketEncryption.KMS, encryption_key=key, bucket_key_enabled=True, enforce_ssl=True, versioned=True,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL, object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
            object_lock_default_retention=s3.ObjectLockRetention.governance(cdk.Duration.days(365)), removal_policy=cdk.RemovalPolicy.RETAIN,
        )  # fmt: skip
        accept(ledger, "Each object is a line of the ledger, sealed and locked for a year: a second log would say less.", "AwsSolutions-S1")

        me = iam.Role(self, "Worker", role_name=WORKER, assumed_by=iam.ServicePrincipal("ecs-tasks.amazonaws.com"))
        records.grant_consume_messages(me)
        approvals.grant_consume_messages(me)
        topic.grant_publish(me)
        me.add_to_policy(
            iam.PolicyStatement(sid="AddLines", actions=["s3:PutObject", "s3:GetObject"], resources=[ledger.arn_for_objects("ledger/*")])
        )
        me.add_to_policy(iam.PolicyStatement(sid="FindLines", actions=["s3:ListBucket"], resources=[ledger.bucket_arn]))
        key.grant_encrypt_decrypt(me)
        becomes = [role(watched, HANDS)] + ([role(management, ABOVE)] if policy else [])
        me.add_to_policy(iam.PolicyStatement(sid="ReachIn", actions=["sts:AssumeRole"], resources=becomes))
        if trail := settings.get("FIREBREAK_TRAIL"):
            old = s3.Bucket.from_bucket_name(self, "Trail", trail)
            old.grant_read(me)
        if models := in_bedrock(settings.get("FIREBREAK_MODEL", "")):
            routes = [f"arn:aws:bedrock:{self.region}:{self.account}:inference-profile/{one}" for one in models]
            bases = [f"arn:aws:bedrock:{where}::foundation-model/{one.split('.', 1)[1]}" for one in models for where in ("", "*")]
            me.add_to_policy(iam.PolicyStatement(sid="AskAModel", actions=["bedrock:InvokeModel"], resources=routes))
            me.add_to_policy(iam.PolicyStatement(
                sid="WhereverItIsRouted", actions=["bedrock:InvokeModel"], resources=bases,
                conditions={"StringEquals": {"bedrock:InferenceProfileArn": routes}},
            ))  # fmt: skip
        accept(
            me, "The lines of the ledger, whose names are numbers, the wildcards of grant_encrypt_decrypt on its own key, and the regions "
            "Bedrock may route a model to.", "AwsSolutions-IAM5",
        )  # fmt: skip

        # A public address and nothing listening: a NAT would cost more than Firebreak does, and it only ever calls out.
        vpc = ec2.Vpc(
            self, "Net", max_azs=2, nat_gateways=0,
            subnet_configuration=[ec2.SubnetConfiguration(name="out", subnet_type=ec2.SubnetType.PUBLIC, cidr_mask=26)],
            flow_logs={"All": ec2.FlowLogOptions(destination=ec2.FlowLogDestination.to_cloud_watch_logs())},
        )  # fmt: skip
        closed = ec2.SecurityGroup(self, "Closed", vpc=vpc, allow_all_outbound=False, description="Nobody comes in. Out, only to HTTPS")
        closed.add_egress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(443), "AWS, and the model if there is one")
        cluster = ecs.Cluster(self, "Cluster", vpc=vpc, container_insights_v2=ecs.ContainerInsights.ENABLED)
        task = ecs.FargateTaskDefinition(
            self, "Task", cpu=512, memory_limit_mib=2048, task_role=me, volumes=[ecs.Volume(name="work")],
            runtime_platform=ecs.RuntimePlatform(cpu_architecture=ecs.CpuArchitecture.ARM64, operating_system_family=ecs.OperatingSystemFamily.LINUX),
        )  # fmt: skip
        environment = {
            "FIREBREAK_ACCOUNT": watched, "FIREBREAK_WATCHED_ROLE": becomes[0], "FIREBREAK_PARTNERS": self.account,
            "FIREBREAK_EVENTS": records.queue_url, "FIREBREAK_APPROVALS": approvals.queue_url,
            "FIREBREAK_TOPIC": topic.topic_arn, "FIREBREAK_LEDGER": ledger.bucket_name, **settings,
        }  # fmt: skip
        if policy:
            environment |= {"FIREBREAK_POLICY": policy, "FIREBREAK_MANAGEMENT_ROLE": becomes[1]}
        diary = logs.LogGroup(self, "Diary", retention=logs.RetentionDays.THREE_MONTHS)
        box = task.add_container(
            "firebreak", image=ecs.ContainerImage.from_registry(image), environment=environment, readonly_root_filesystem=True, user="10001",
            logging=ecs.LogDrivers.aws_logs(stream_prefix="watch", log_group=diary), stop_timeout=cdk.Duration.seconds(110),
            health_check=ecs.HealthCheck(command=["CMD", "python", "-m", "firebreak.alive"], start_period=cdk.Duration.minutes(5)),
        )  # fmt: skip
        if model_key:
            box.add_secret("ANTHROPIC_API_KEY", ecs.Secret.from_secrets_manager(secrets.Secret.from_secret_complete_arn(self, "ModelKey", model_key)))
        box.add_mount_points(ecs.MountPoint(container_path="/work", source_volume="work", read_only=False))
        accept(task, "None of those values opens anything: they are names. There are no passwords to keep.", "AwsSolutions-ECS2")
        ecs.FargateService(
            self, "Service", cluster=cluster, task_definition=task, desired_count=1, min_healthy_percent=0, max_healthy_percent=100,
            security_groups=[closed], assign_public_ip=True, circuit_breaker=ecs.DeploymentCircuitBreaker(rollback=True),
        )  # fmt: skip

        yes = iam.ManagedPolicy(self, "MaySayYes", managed_policy_name="firebreak-may-say-yes", description="For who answers when Firebreak asks")
        approvals.grant_send_messages(yes)

        # --- When Firebreak is the one in trouble --------------------------------------------------------------------------
        def ours(what: str, statistic: str) -> cw.Metric:
            return cw.Metric(namespace="Firebreak", metric_name=what, dimensions_map={"account": watched}, statistic=statistic, period=MINUTE)

        mute = logs.MetricFilter(
            self, "Mute", log_group=diary, filter_pattern=logs.FilterPattern.string_value("$.what", "=", "could not tell"),
            metric_namespace="Firebreak", metric_name="could_not_tell", metric_value="1",
        )  # fmt: skip
        above, breaching = cw.ComparisonOperator.GREATER_THAN_THRESHOLD, cw.TreatMissingData.BREACHING
        alarms = {
            "Silent": cw.Alarm(
                self, "Silent", metric=ours("records", "SampleCount"), threshold=1, evaluation_periods=5, treat_missing_data=breaching,
                comparison_operator=cw.ComparisonOperator.LESS_THAN_THRESHOLD,
                alarm_description="It hasn't said anything for five minutes: nobody is watching",
            ),
            "Behind": cw.Alarm(
                self, "Behind", metric=records.metric_approximate_age_of_oldest_message(period=MINUTE), threshold=60, evaluation_periods=3,
                comparison_operator=above, alarm_description="Records wait more than a minute: a thief gains that time",
            ),
            "Late": cw.Alarm(
                self, "Late", metric=ours("late_median", "Average"), threshold=120, evaluation_periods=10, comparison_operator=above,
                alarm_description="Records reach us two minutes late or more. AWS is slow, or something between the accounts is",
            ),
            "LostRecords": cw.Alarm(
                self, "LostRecords", metric=lost.metric_approximate_number_of_messages_visible(period=MINUTE), threshold=0, evaluation_periods=1,
                comparison_operator=above, alarm_description="Something could not be processed five times in a row",
            ),
            "CannotTell": cw.Alarm(
                self, "CannotTell", metric=mute.metric(statistic="Sum", period=MINUTE), threshold=0, evaluation_periods=1,
                comparison_operator=above, alarm_description="It cut or it asked, and the news didn't go out",
            ),
        }  # fmt: skip
        for alarm in alarms.values():
            alarm.add_alarm_action(cw_actions.SnsAction(topic))
        cdk.CfnOutput(self, "News topic", value=topic.topic_arn, description="Subscribe whoever is on call")


class Watched(cdk.Stack):
    def __init__(self, app: cdk.App, name: str, *, home: str, **more: Any) -> None:
        super().__init__(app, name, **more)
        sends = iam.Role(self, "Sends", assumed_by=iam.ServicePrincipal("events.amazonaws.com"))
        bus = f"arn:aws:events:{REGION}:{home}:event-bus/{BUS}"
        sends.add_to_policy(iam.PolicyStatement(actions=["events:PutEvents"], resources=[bus]))
        events.CfnRule(
            self, "Records", description="What CloudTrail notes down, to Firebreak", state="ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS",
            event_pattern={"detail-type": ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"]},
            targets=[events.CfnRule.TargetProperty(id="home", arn=bus, role_arn=sends.role_arn)],
        )  # fmt: skip
        if self.region != REGION:
            return  # in the other regions, only the records
        trust = iam.PrincipalWithConditions(iam.AccountPrincipal(home), {"ArnEquals": {"aws:PrincipalArn": role(home, WORKER)}})
        hands = iam.Role(
            self, "Hands", role_name=HANDS, assumed_by=trust, description="Firebreak cuts with this. Everything it does is in its ledger"
        )
        hands.add_to_policy(iam.PolicyStatement(sid="Cut", actions=[f"{s}:{a}" for s, many in NEEDS.items() for a in many], resources=["*"]))
        mine = role(self.account, HANDS)
        hands.add_to_policy(iam.PolicyStatement(
            sid="NotItself", effect=iam.Effect.DENY, resources=[mine],
            actions=["iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:UpdateAssumeRolePolicy"],
        ))  # fmt: skip
        accept(
            hands, "It has to be able to cut anybody. What it may do is short, comes from the code, and a test keeps it exact.", "AwsSolutions-IAM5"
        )


class Over(cdk.Stack):
    def __init__(self, app: cdk.App, name: str, *, home: str, watched: str, spared: tuple[str, ...], **more: Any) -> None:
        super().__init__(app, name, **more)
        empty = json.loads(Above(None, "", HANDS, spared).render(Cuts()))
        policy = organizations.CfnPolicy(
            self, "Policy", name="firebreak", type="SERVICE_CONTROL_POLICY", content=empty, target_ids=[watched],
            description="Firebreak writes here what it cuts. Do not edit by hand",
        )  # fmt: skip
        trust = iam.PrincipalWithConditions(iam.AccountPrincipal(home), {"ArnEquals": {"aws:PrincipalArn": role(home, WORKER)}})
        writes = iam.Role(self, "Writes", role_name=ABOVE, assumed_by=trust)
        only = f"arn:aws:organizations::{self.account}:policy/*/service_control_policy/{policy.attr_id}"
        writes.add_to_policy(iam.PolicyStatement(actions=["organizations:DescribePolicy", "organizations:UpdatePolicy"], resources=[only]))
        accept(writes, "The star stands for the id of the organization. The policy is one.", "AwsSolutions-IAM5")
        cdk.CfnOutput(self, "Policy id", value=policy.attr_id, description="cdk deploy firebreak-home -c policy=...")


def build(context: dict[str, Any], out: str | None = None) -> cdk.App:
    app = cdk.App(context=context, outdir=out)

    def ask(name: str, shape: str, default: str | None = None) -> str:
        value = app.node.try_get_context(name)
        value = default if value is None else str(value)
        if value is None or not re.fullmatch(shape, value):
            raise SystemExit(f"cdk … -c {name}=… is needed, shaped like {shape}")
        return value

    accounts = {name: ask(name, r"\d{12}") for name in ("home", "watched", "management")}
    if len(set(accounts.values())) != 3:
        raise SystemExit("three different accounts: if Firebreak lives with what it watches, a thief there finds it")
    image = ask("image", r"[\w./:-]+@sha256:[0-9a-f]{64}")
    settings = {str(k): str(v) for k, v in (app.node.try_get_context("settings") or {}).items()}
    spared = tuple(x for x in settings.get("FIREBREAK_SPARED", "").replace(",", " ").split() if x)

    model, key = settings.get("FIREBREAK_MODEL", ""), ask("model_key", r"arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:secret:[\w/+=.@-]+|", "")
    try:
        at_anthropic = bool(model and not in_bedrock(model))
    except ValueError as error:
        raise SystemExit(str(error)) from error
    if at_anthropic != bool(key):
        raise SystemExit("a model at Anthropic needs -c model_key=…, and one in Bedrock works without it: FIREBREAK_MODEL says which one")

    def where(name: str, region: str = REGION) -> cdk.Environment:
        return cdk.Environment(account=accounts[name], region=region)

    Over(app, "firebreak-above", home=accounts["home"], watched=accounts["watched"], spared=spared, env=where("management"))
    policy = ask("policy", r"p-[0-9a-z]{8,128}|", "")
    Home(
        app, "firebreak-home", watched=accounts["watched"], management=accounts["management"], policy=policy, image=image,
        model_key=key, settings=settings, env=where("home"),
    )  # fmt: skip
    for region in ask("regions", r"[a-z0-9,-]+", REGION).split(","):
        Watched(app, f"firebreak-watched-{region}", home=accounts["home"], env=where("watched", region))
    cdk.Tags.of(app).add("project", "firebreak")
    cdk.Validations.of(app).add_plugins(AwsSolutionsChecks(app))
    return app


if __name__ == "__main__":
    os.environ.setdefault("JSII_SILENCE_WARNING_DEPRECATED_NODE_VERSION", "1")
    build({}).synth()
