"""Source-only arithmetic on fabricated cohorts already selected elsewhere."""

from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
import json
import random
from statistics import median
from typing import Literal


Estimator = Literal["macro-quality", "micro-precision", "micro-recall", "median-paired-latency"]
Gate = Literal["baseline-eligibility", "window-ties", "empty-reference", "partial-outcome"]
GATES = ("baseline-eligibility", "window-ties", "empty-reference", "partial-outcome")
ESTIMATORS = ("macro-quality", "micro-precision", "micro-recall", "median-paired-latency")
DRAWS = 10_000
MAX_TASKS = 512


@dataclass(frozen=True)
class ReferenceCounts:
    true_positives: int
    returned: int
    expected: int


@dataclass(frozen=True)
class QualityPair:
    left: Fraction | ReferenceCounts
    right: Fraction | ReferenceCounts


@dataclass(frozen=True)
class Task:
    repository_id: str
    task_id: str
    observation: QualityPair | Fraction | None = None
    gate: Gate | None = None


@dataclass(frozen=True)
class Estimate:
    planned_tasks: int
    contributing_tasks: int
    point: Fraction | None
    interval: tuple[Fraction, Fraction] | None
    status: str
    left: Fraction | None = None
    right: Fraction | None = None
    counts: tuple[ReferenceCounts, ReferenceCounts] | None = None


def _id(value):
    return (type(value) is str and 0 < len(value) <= 512
            and all(32 <= ord(char) <= 126 for char in value))


def _checked_rows(planned_ids, tasks, estimator):
    if (type(planned_ids) is not tuple or type(tasks) is not tuple
            or len(planned_ids) > MAX_TASKS or len(tasks) > MAX_TASKS):
        raise ValueError("bounded tuple inputs required")
    if any(not _id(task_id) for task_id in planned_ids):
        raise ValueError("invalid planned task ID")
    if tuple(sorted(set(planned_ids))) != planned_ids:
        raise ValueError("planned task IDs must be unique and ascending ASCII")

    seen = set()
    for task in tasks:
        if type(task) is not Task or not _id(task.task_id) or not _id(task.repository_id):
            raise ValueError("invalid task identity")
        if task.task_id in seen:
            raise ValueError("duplicate task observation")
        seen.add(task.task_id)
        value = task.observation
        if task.gate is not None:
            if task.gate not in GATES or value is not None:
                raise ValueError("invalid unresolved gate")
        elif estimator == "median-paired-latency":
            if value is not None and type(value) is not Fraction:
                raise ValueError("expected exact signed latency or an unavailable task")
        else:
            if type(value) is not QualityPair:
                raise ValueError("quality tasks require paired observations or an explicit gate")
            for arm in (value.left, value.right):
                if estimator == "macro-quality":
                    if type(arm) is not Fraction or not 0 <= arm <= 1:
                        raise ValueError("expected an exact quality score in [0, 1]")
                else:
                    _check_counts(arm)
            if estimator != "macro-quality" and value.left.expected != value.right.expected:
                raise ValueError("matched reference arms must use the same ground truth")
    if seen != set(planned_ids):
        raise ValueError("observations must exactly match the planned task IDs")
    return sorted(tasks, key=lambda task: (task.repository_id, task.task_id))


def _check_counts(counts):
    if type(counts) is not ReferenceCounts:
        raise ValueError("expected reference counts")
    fields = (counts.true_positives, counts.returned, counts.expected)
    if any(type(value) is not int or value < 0 for value in fields):
        raise ValueError("reference counts must be nonnegative integers")
    if counts.expected == 0:
        raise ValueError("empty reference requires explicit unresolved gate")
    if counts.true_positives > min(counts.returned, counts.expected) or counts.returned > 100:
        raise ValueError("inconsistent counts for the first-100 window")


def _pool(arms):
    return ReferenceCounts(
        sum(arm.true_positives for arm in arms),
        sum(arm.returned for arm in arms),
        sum(arm.expected for arm in arms),
    )


def _quality(observations, estimator):
    arms = tuple(zip(*((pair.left, pair.right) for pair in observations)))
    if estimator == "macro-quality":
        left, right = (sum(arm) / len(arm) for arm in arms)
        return left, right, None

    counts = tuple(_pool(arm) for arm in arms)
    denominators = tuple(
        arm.returned if estimator == "micro-precision" else arm.expected for arm in counts
    )
    fractions = tuple(
        Fraction(arm.true_positives, denominator) if denominator else None
        for arm, denominator in zip(counts, denominators)
    )
    return (*fractions, counts)


def _stream(seed, key):
    if (type(seed) is not int or seed.bit_length() > 512 or type(key) is not tuple
            or len(key) != 8 or any(not _id(field) for field in key)):
        raise ValueError("invalid seed or ordered interval key")
    encoded = json.dumps([seed, *key], ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return random.Random(int.from_bytes(sha256(encoded).digest(), "big"))


def estimate(planned_ids, tasks, *, seed: int, interval_key: tuple[str, ...]) -> Estimate:
    """Compute one planned paired aggregate from explicit fabricated task observations."""
    rng = _stream(seed, interval_key)
    estimator = interval_key[-1]
    if estimator not in ESTIMATORS:
        raise ValueError("unknown arithmetic estimator")
    is_latency = estimator == "median-paired-latency"
    if interval_key[0] != ("timing" if is_latency else "quality"):
        raise ValueError("interval kind and estimator disagree")
    if estimator.startswith("micro-"):
        metric = "precision-at-100" if estimator == "micro-precision" else "recall-at-100"
        if interval_key[4:6] != ("references", metric):
            raise ValueError("reference operation and metric must match micro estimator")
    if interval_key[2] == interval_key[3]:
        raise ValueError("a paired interval needs distinct methods")
    ordered = _checked_rows(planned_ids, tasks, estimator)
    planned = len(ordered)
    unresolved = sorted({task.gate for task in ordered if task.gate is not None})
    if unresolved:
        return Estimate(planned, 0, None, None, ", ".join(unresolved))
    groups = {}
    for task in ordered:
        if task.observation is not None:
            groups.setdefault(task.repository_id, []).append(task.observation)
    observations = [value for group in groups.values() for value in group]
    contributing = len(observations)
    if not observations:
        return Estimate(planned, 0, None, None, "no-contributing-tasks")

    left = right = counts = None
    if is_latency:
        point = median(observations)
    else:
        left, right, counts = _quality(observations, estimator)
        if left is None or right is None:
            return Estimate(planned, contributing, None, None, "empty-pooled-return", left, right, counts)
        point = left - right

    status = "available"
    endpoints = None
    if any(len(group) < 2 for group in groups.values()):
        status = "singleton-repository"
    else:
        draws = []
        for _ in range(DRAWS):
            sampled = [
                group[rng.randrange(len(group))]
                for group in groups.values()
                for _ in group
            ]
            if is_latency:
                draw = median(sampled)
            else:
                draw_left, draw_right, _ = _quality(sampled, estimator)
                if draw_left is None or draw_right is None:
                    status = "undefined-draw"
                    break
                draw = draw_left - draw_right
            draws.append(draw)
        if status == "available":
            draws.sort()
            endpoints = (draws[249], draws[9749])
    return Estimate(planned, contributing, point, endpoints, status, left, right, counts)
