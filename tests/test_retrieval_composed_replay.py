"""Compose reviewed offline draft controls with one invented positive cohort."""

from dataclasses import dataclass, replace
from fractions import Fraction
import unittest

from retrieval import estimator, replay_keys as keys
from retrieval.warm_timing import measure


METHODS = ("left", "right")
OPERATION = "definition"
QUALITY_IDS = ("amber", "birch", "cedar")
TIMING_IDS = (*QUALITY_IDS, "dune")
REPOSITORY = "invented-repo"
ACCEPTED_LOCATION = ("invented/example.txt", 42)
DECOY_LOCATION = ("invented/example.txt", 7)


@dataclass(frozen=True)
class FabricatedObservation:
    status: keys.Status
    duration: int | None
    locations: tuple[tuple[str, int], ...] = ()


def completed(ns, *locations):
    return FabricatedObservation(keys.Status.COMPLETED, ns, locations)


# The timeout retains an apparent hit for diagnosis. Amber's second left
# outcome also has a completed hit, to catch replacing the first with a retry.
TIMEOUT_WITH_PREFIX = FabricatedObservation(keys.Status.TIMEOUT, None, (ACCEPTED_LOCATION,))
TIMEOUT = FabricatedObservation(keys.Status.TIMEOUT, None)
CAPTURE = {
    ("amber", "left"): (
        TIMEOUT_WITH_PREFIX, completed(0, ACCEPTED_LOCATION), completed(10), completed(11), completed(100),
    ),
    ("amber", "right"): (
        completed(500, ACCEPTED_LOCATION), completed(0), completed(1), completed(20), TIMEOUT,
    ),
    ("birch", "left"): (completed(0, DECOY_LOCATION), completed(1), completed(4), completed(8), completed(100)),
    ("birch", "right"): (completed(0, ACCEPTED_LOCATION), completed(0), completed(2), completed(2), TIMEOUT),
    ("cedar", "left"): (completed(1, ACCEPTED_LOCATION), *(completed(1),) * 4),
    ("cedar", "right"): (completed(5),) * 5,
    ("dune", "left"): (completed(5), completed(8), completed(9), TIMEOUT, TIMEOUT),
    ("dune", "right"): (completed(6), completed(7), TIMEOUT, TIMEOUT, TIMEOUT),
}


def arm(task_id, method):
    return keys.Arm(task_id, OPERATION, method)


# Declare schedule from the fixture's pre-observation roster. CAPTURE is read
# independently so loss of a whole captured arm cannot shrink the schedule.
PLAN = tuple(
    keys.PlanRow(arm(task_id, method), True, True, task_id in QUALITY_IDS)
    for task_id in TIMING_IDS
    for method in METHODS
)
TIMING_ONLY = (arm("dune", "left"), arm("dune", "right"))
SCHEDULE = tuple(
    keys.ScheduleRow(keys.Call(row.arm, repetition), f"setup-{row.arm.method_id}")
    for row in PLAN
    for repetition in (1, 2, 3, 4, 5)
)


def join(capture, *, schedule=SCHEDULE, plan=PLAN, timing_only=TIMING_ONLY):
    payloads = {
        keys.Call(arm(task_id, method), repetition): observation
        for (task_id, method), observations in capture.items()
        for repetition, observation in enumerate(observations, 1)
    }
    outcomes = tuple(
        keys.Outcome(call, observation.status, attempt_call=call, nanoseconds=observation.duration)
        for call, observation in reversed(tuple(payloads.items()))
    )
    replay = keys.join_replay(
        holdout_tasks=tuple((task_id, OPERATION) for task_id in TIMING_IDS),
        declared_methods=METHODS,
        quality_plan=plan,
        approved_timing_only=timing_only,
        schedule=schedule,
        outcomes=outcomes,
        failed_setups=(),
    )
    return replay, payloads


def quality_rows(replay, payloads):
    # Apply the proposed positive hit credit only to tiny prevalidated fixtures.
    # No native windows, scope adjudication, or corpus adapter is modeled here.
    scores = {
        first.call.arm: Fraction(
            first.status is keys.Status.COMPLETED
            and ACCEPTED_LOCATION in payloads[first.call].locations
        )
        for first in replay.quality_first
    }
    return tuple(
        estimator.Task(REPOSITORY, task_id, estimator.QualityPair(
            scores[arm(task_id, "left")], scores[arm(task_id, "right")],
        ))
        for task_id in QUALITY_IDS
    )


def timing_measurements(replay):
    # Only these two typed statuses occur in this fabricated capture.
    timing_statuses = {
        keys.Status.COMPLETED: "completed",
        keys.Status.TIMEOUT: "timeout",
    }
    rows = [
        dict(
            task=outcome.call.arm.task_id,
            operation=outcome.call.arm.operation,
            rep=outcome.call.repetition,
            method=outcome.call.arm.method_id,
            status=timing_statuses[outcome.status],
            ns=outcome.nanoseconds,
        )
        for outcome in replay.ordered
    ]
    return {task_id: measure(rows, task_id, OPERATION) for task_id in TIMING_IDS}


def estimate(planned_ids, rows, kind, metric, statistic):
    return estimator.estimate(
        planned_ids,
        rows,
        seed=682,
        interval_key=(kind, "invented-holdout", *METHODS, OPERATION, metric, "warm", statistic),
    )


class ComposedReplay(unittest.TestCase):
    def test_first_quality_outcome_and_independent_timing_cohort(self):
        replay, payloads = join(CAPTURE)
        self.assertEqual(tuple(row.call for row in replay.ordered), tuple(row.call for row in SCHEDULE))
        first = {row.call.arm: row for row in replay.quality_first}
        self.assertEqual(len(first), 6)
        self.assertTrue(all(row.call.repetition == 1 for row in first.values()))
        amber_left = first[arm("amber", "left")]
        self.assertIs(amber_left.status, keys.Status.TIMEOUT)
        self.assertEqual(payloads[amber_left.call].locations, (ACCEPTED_LOCATION,))
        self.assertEqual(payloads[replace(amber_left.call, repetition=2)], completed(0, ACCEPTED_LOCATION))
        birch_left = first[arm("birch", "left")]
        self.assertIs(birch_left.status, keys.Status.COMPLETED)
        self.assertEqual(payloads[birch_left.call].locations, (DECOY_LOCATION,))

        quality = quality_rows(replay, payloads)
        self.assertEqual(tuple(task.observation for task in quality), (
            estimator.QualityPair(Fraction(0), Fraction(1)),
            estimator.QualityPair(Fraction(0), Fraction(1)),
            estimator.QualityPair(Fraction(1), Fraction(0)),
        ))
        self.assertEqual(
            estimate(QUALITY_IDS, quality, "quality", "hit-coverage", "macro-quality"),
            estimator.Estimate(3, 3, Fraction(-1, 3), (Fraction(-1), Fraction(1)), "available",
                               left=Fraction(1, 3), right=Fraction(2, 3)),
        )

        timing = timing_measurements(replay)
        self.assertEqual(timing, {
            "amber": ([2, 3, 4], Fraction(9), {"left": Fraction(21, 2), "right": Fraction(21, 2)}),
            "birch": ([1, 2, 3, 4], Fraction(3, 2), {"left": Fraction(4), "right": Fraction(1)}),
            "cedar": ([1, 2, 3, 4, 5], Fraction(-4), {"left": Fraction(1), "right": Fraction(5)}),
            "dune": ([1, 2], None, {"left": Fraction(8), "right": Fraction(13, 2)}),
        })
        timing_rows = tuple(
            estimator.Task(REPOSITORY, task_id, timing[task_id][1]) for task_id in TIMING_IDS
        )
        self.assertEqual(
            estimate(TIMING_IDS, timing_rows, "timing", "latency-ns", "median-paired-latency"),
            estimator.Estimate(4, 3, Fraction(3, 2), (Fraction(-4), Fraction(9)), "available"),
        )

    def test_lost_arms_cannot_shrink_authoritative_rosters(self):
        for task_id, method in (("amber", "left"), ("dune", "right")):
            with self.subTest(task_id=task_id, method=method):
                lost_arm = arm(task_id, method)
                capture = {key: value for key, value in CAPTURE.items() if key != (task_id, method)}
                shortened_schedule = tuple(row for row in SCHEDULE if row.call.arm != lost_arm)
                with self.assertRaisesRegex(ValueError, r"warm outcomes: 5 missing"):
                    join(capture)
                with self.assertRaisesRegex(ValueError, r"warm schedule: 5 missing"):
                    join(capture, schedule=shortened_schedule)
                shortened_plan = tuple(row for row in PLAN if row.arm != lost_arm)
                with self.assertRaisesRegex(ValueError, r"quality plan: 1 missing"):
                    join(capture, schedule=shortened_schedule, plan=shortened_plan)


if __name__ == "__main__":
    unittest.main()
