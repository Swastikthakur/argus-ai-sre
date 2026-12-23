"""Closed AWS metrics schema. No raw logs, resource identifiers or arbitrary text."""

from __future__ import annotations

from math import isfinite

# Metric name, CloudWatch statistic. The dimensions are fixed by resource type.
METRICS = {
    "alb": {
        "RequestCount": "Sum",
        "HTTPCode_Target_5XX_Count": "Sum",
        "HealthyHostCount": "Minimum",
        "UnHealthyHostCount": "Maximum",
        "TargetResponseTime": "p95",
    },
    "ecs": {"CPUUtilization": "Average", "MemoryUtilization": "Average"},
    "rds": {
        "CPUUtilization": "Average",
        "DatabaseConnections": "Maximum",
        "FreeableMemory": "Minimum",
        "FreeStorageSpace": "Minimum",
        "ReadLatency": "Average",
        "WriteLatency": "Average",
    },
    "sqs": {"ApproximateNumberOfMessagesVisible": "Maximum", "ApproximateAgeOfOldestMessage": "Maximum"},
    "ec2": {"CPUUtilization": "Average", "StatusCheckFailed": "Maximum"},
}
NAMESPACES = {"alb": "AWS/ApplicationELB", "ecs": "AWS/ECS", "rds": "AWS/RDS", "sqs": "AWS/SQS", "ec2": "AWS/EC2"}
DIMENSIONS = {
    "alb": ("LoadBalancer", "TargetGroup"),
    "ecs": ("ClusterName", "ServiceName"),
    "rds": ("DBInstanceIdentifier",),
    "sqs": ("QueueName",),
    "ec2": ("InstanceId",),
}
SCOPE = "alb_target_selected_requests"


def number(value):
    return type(value) in (float, int) and 0 <= value <= 1e15 and isfinite(value)


def validate_cloudwatch(kind, payload, name_pattern):
    """Reject unexpected fields/types instead of trying to redact arbitrary AWS data."""
    keys = set(payload)
    if kind == "window":
        return (
            keys == {"window", "total", "errors", "scope"}
            and payload.get("scope") == SCOPE
            and (number(payload.get("total")) and number(payload.get("errors")))
        )
    if kind == "inventory":
        if (
            keys != {"resource_type", "metrics", "missing"}
            or not isinstance(payload.get("resource_type"), str)
            or payload.get("resource_type") not in METRICS
        ):
            return False
        allowed = set(METRICS[payload["resource_type"]])
        values, missing = payload["metrics"], payload["missing"]
        return (
            isinstance(values, dict)
            and isinstance(missing, list)
            and all(isinstance(k, str) and k in allowed for k in missing)
            and len(set(missing)) == len(missing)
            and set(values).isdisjoint(missing)
            and set(values) | set(missing) == allowed
            and all(number(v) for v in values.values())
        )
    if kind == "alert":
        return (
            keys == {"alertname", "status"}
            and isinstance(payload.get("alertname"), str)
            and bool(name_pattern.fullmatch(payload["alertname"]))
            and payload.get("status") in ("firing", "resolved", "insufficient_data")
        )
    return False
