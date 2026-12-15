"""Fabricated-only validation of typed warm replay identities."""

from dataclasses import dataclass
from enum import Enum
from typing import NamedTuple


REPETITIONS = range(1, 6)
OPERATIONS = frozenset((
    "definition", "references", "ambiguous-name", "prose-discovery",
    "expected-absence",
))


class Arm(NamedTuple):
    task_id: str
    operation: str
    method_id: str


@dataclass(frozen=True)
class PlanRow:
    arm: Arm
    requested: bool
    supported: bool
    quality_eligible: bool


@dataclass(frozen=True)
class Call:
    arm: Arm
    repetition: int


@dataclass(frozen=True)
class ScheduleRow:
    call: Call
    setup_id: str


class Status(Enum):
    COMPLETED = "completed"
    INCOMPLETE = "incomplete"
    TIMEOUT = "timeout"
    INVOCATION_ERROR = "invocation-error"
    SKIPPED = "skipped-after-failed-setup"


@dataclass(frozen=True)
class FailedSetup:
    setup_id: str
    method_id: str


@dataclass(frozen=True)
class Outcome:
    call: Call
    status: Status
    attempt_call: Call | None = None
    failed_setup_id: str | None = None
    nanoseconds: int | None = None


@dataclass(frozen=True)
class JoinedReplay:
    ordered: tuple[Outcome, ...]
    quality_first: tuple[Outcome, ...]


def _id(value):
    if type(value) is not str or not 1 <= len(value) <= 512 or any(
        not " " <= char <= "~" for char in value
    ):
        raise ValueError(f"invalid ID: {value!r}")
    return value


def _arm(arm):
    if type(arm) is not Arm:
        raise ValueError("expected a typed arm")
    _id(arm.task_id)
    _id(arm.method_id)
    if _id(arm.operation) not in OPERATIONS:
        raise ValueError(f"unknown operation: {arm.operation!r}")
    return arm


def _call(call):
    if type(call) is not Call:
        raise ValueError("expected a typed call")
    _arm(call.arm)
    if type(call.repetition) is not int or call.repetition not in REPETITIONS:
        raise ValueError(f"invalid repetition: {call.repetition!r}")
    return call


def _unique(values, key, name):
    indexed = {}
    for value in values:
        identity = key(value)
        if identity in indexed:
            raise ValueError(f"duplicate {name}: {identity!r}")
        indexed[identity] = value
    return indexed


def _exact(expected, observed, name):
    missing = expected - observed.keys()
    extra = observed.keys() - expected
    if missing or extra:
        sample = next(iter(missing or extra))
        raise ValueError(f"{name}: {len(missing)} missing, {len(extra)} extra, e.g. {sample!r}")


def _plan_arm(row):
    if type(row) is not PlanRow:
        raise ValueError("expected a typed plan row")
    flags = (row.requested, row.supported, row.quality_eligible)
    if any(type(flag) is not bool for flag in flags):
        raise ValueError("plan flags must be booleans")
    if (row.supported and not row.requested) or (row.quality_eligible and not row.supported):
        raise ValueError(f"inconsistent plan flags for {row.arm!r}")
    return _arm(row.arm)


def _validate_outcome(row, setup_id, setup_by_id):
    if type(row.status) is not Status:
        raise ValueError("expected a typed outcome status")
    if row.status is Status.SKIPPED:
        failed = setup_by_id.get(setup_id)
        if (
            row.attempt_call is not None
            or _id(row.failed_setup_id) != setup_id
            or failed is None
            or failed.method_id != row.call.arm.method_id
        ):
            raise ValueError(f"skipped call requires its scheduled failed setup: {row.call!r}")
    elif _call(row.attempt_call) != row.call or row.failed_setup_id is not None or setup_id in setup_by_id:
        raise ValueError(f"invalid attempted-call binding: {row.call!r}")

    if row.status is Status.COMPLETED:
        if type(row.nanoseconds) is not int or row.nanoseconds < 0:
            raise ValueError("completed outcome requires nonnegative integer nanoseconds")
    elif row.nanoseconds is not None:
        raise ValueError("duration is only for completed outcomes")


def join_replay(
    *, holdout_tasks, declared_methods, quality_plan, approved_timing_only,
    schedule, outcomes, failed_setups,
):
    """Join bounded fabricated inputs already typed by the caller.

    holdout_tasks supplies (task ID, operation) pairs; quality_plan projects
    the complete frozen task-by-method matrix with 'any eligible metric'.
    approved_timing_only supplies distinct extra arms from a separately
    reviewed timing plan, projected and deduplicated by the caller.
    """
    tasks = _unique(holdout_tasks, lambda task: _id(task[0]), "holdout task")
    methods = _unique(declared_methods, _id, "declared method")
    expected_arms = {
        _arm(Arm(task_id, operation, method))
        for task_id, operation in tasks.values()
        for method in methods
    }
    plan_by_arm = _unique(quality_plan, _plan_arm, "quality plan arm")
    _exact(expected_arms, plan_by_arm, "quality plan")
    quality = {arm for arm, row in plan_by_arm.items() if row.quality_eligible}

    timing_only = _unique(approved_timing_only, _arm, "timing-only arm")
    for arm in timing_only:
        row = plan_by_arm.get(arm)
        if row is None or not row.supported or arm in quality:
            raise ValueError(f"invalid timing-only arm: {arm!r}")

    expected_calls = {
        Call(arm, repetition)
        for arm in quality | timing_only.keys()
        for repetition in REPETITIONS
    }
    by_schedule = _unique(schedule, lambda row: _call(row.call), "scheduled call")
    _exact(expected_calls, by_schedule, "warm schedule")
    by_outcome = _unique(outcomes, lambda row: _call(row.call), "warm outcome")
    _exact(expected_calls, by_outcome, "warm outcomes")

    setup_by_id = _unique(failed_setups, lambda row: _id(row.setup_id), "failed setup")
    setup_methods = {}
    for call, scheduled in by_schedule.items():
        setup_id = _id(scheduled.setup_id)
        method = call.arm.method_id
        if setup_methods.setdefault(setup_id, method) != method:
            raise ValueError(f"setup ID shared across methods: {setup_id!r}")
        _validate_outcome(by_outcome[call], setup_id, setup_by_id)

    return JoinedReplay(
        tuple(by_outcome[call] for call in by_schedule),
        tuple(
            by_outcome[call] for call in by_schedule
            if call.repetition == 1 and call.arm in quality
        ),
    )
