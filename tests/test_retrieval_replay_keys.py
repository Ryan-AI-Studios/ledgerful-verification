"""Only fictional holdout, method, setup, and outcome records."""

from dataclasses import replace
import unittest

from retrieval.replay_keys import (
    Arm, Call, FailedSetup, Outcome, PlanRow, ScheduleRow, Status, join_replay,
)


QUALITY = Arm("toy-holdout", "definition", "toy-quality")
OUTSIDE_PAIR = Arm("toy-holdout", "definition", "toy-quality-without-timing")
TIMING_ONLY = Arm("toy-holdout", "definition", "toy-timing")
UNSUPPORTED = Arm("toy-holdout", "definition", "toy-unsupported")
CALIBRATION = Arm("toy-calibration", "definition", QUALITY.method_id)


def fixture():
    arms = (QUALITY, OUTSIDE_PAIR, TIMING_ONLY)
    schedule = tuple(
        ScheduleRow(Call(arm, rep), f"fixture setup {arm.method_id}")
        for rep in (3, 1, 5, 2, 4)
        for arm in arms
    )
    return dict(
        holdout_tasks=((QUALITY.task_id, QUALITY.operation),),
        declared_methods=tuple(arm.method_id for arm in (*arms, UNSUPPORTED)),
        quality_plan=(
            PlanRow(QUALITY, True, True, True),
            PlanRow(OUTSIDE_PAIR, True, True, True),
            PlanRow(TIMING_ONLY, True, True, False),
            PlanRow(UNSUPPORTED, True, False, False),
        ),
        approved_timing_only=(TIMING_ONLY,),
        schedule=schedule,
        outcomes=tuple(
            Outcome(row.call, Status.COMPLETED, row.call, nanoseconds=0)
            for row in reversed(schedule)
        ),
        failed_setups=(),
    )


def remove_arm(inputs, arm):
    for field in ("schedule", "outcomes"):
        inputs[field] = tuple(row for row in inputs[field] if row.call.arm != arm)


def add_arm(inputs, arm):
    for repetition in range(1, 6):
        call = Call(arm, repetition)
        inputs["schedule"] += (ScheduleRow(call, "fixture extra setup"),)
        inputs["outcomes"] += (Outcome(call, Status.COMPLETED, call, nanoseconds=7),)


class ReplayKeyControls(unittest.TestCase):
    def test_schedule_order_and_score_first_remain_distinct(self):
        inputs = fixture()
        first = Call(QUALITY, 1)
        inputs["outcomes"] = tuple(
            Outcome(first, Status.TIMEOUT, attempt_call=first) if row.call == first else row
            for row in inputs["outcomes"]
        )
        replay = join_replay(**inputs)
        self.assertEqual(tuple(row.call for row in replay.ordered), tuple(row.call for row in inputs["schedule"]))
        self.assertEqual(tuple(row.call for row in replay.quality_first), (first, Call(OUTSIDE_PAIR, 1)))
        self.assertIs(replay.quality_first[0].status, Status.TIMEOUT)
        self.assertEqual(replay.ordered[0].nanoseconds, 0)

    def test_drop_both_schedule_and_outcomes_for_all_five_quality_calls(self):
        inputs = fixture()
        remove_arm(inputs, OUTSIDE_PAIR)
        with self.assertRaisesRegex(ValueError, "warm schedule: 5 missing"):
            join_replay(**inputs)

    def test_drop_plan_row_as_well(self):
        inputs = fixture()
        remove_arm(inputs, OUTSIDE_PAIR)
        inputs["quality_plan"] = tuple(row for row in inputs["quality_plan"] if row.arm != OUTSIDE_PAIR)
        with self.assertRaisesRegex(ValueError, "quality plan: 1 missing"):
            join_replay(**inputs)

    def test_repetition_must_be_exact_integer_and_unique(self):
        for repetition in (True, 0, 6, 1.0, 1):
            with self.subTest(repetition=repetition):
                inputs = fixture()
                row, *rest = inputs["schedule"]
                inputs["schedule"] = (replace(row, call=replace(row.call, repetition=repetition)), *rest)
                with self.assertRaisesRegex(ValueError, "invalid repetition|duplicate scheduled"):
                    join_replay(**inputs)

    def test_identity_aliases_in_both_streams_and_attempt_binding(self):
        for alias in (
            QUALITY._replace(method_id=QUALITY.method_id.upper()),
            QUALITY._replace(operation="ambiguous-name"),
            QUALITY._replace(task_id="TOY-HOLDOUT"),
        ):
            with self.subTest(alias=alias):
                inputs = fixture()
                remove_arm(inputs, QUALITY)
                add_arm(inputs, alias)
                with self.assertRaisesRegex(ValueError, "warm schedule: 5 missing, 5 extra"):
                    join_replay(**inputs)
        inputs = fixture()
        row, *rest = inputs["outcomes"]
        inputs["outcomes"] = (replace(row, attempt_call=Call(QUALITY, 2)), *rest)
        with self.assertRaisesRegex(ValueError, "invalid attempted-call binding"):
            join_replay(**inputs)

    def test_unknown_calibration_and_unsupported_arms(self):
        for arm in (CALIBRATION, UNSUPPORTED):
            with self.subTest(arm=arm):
                inputs = fixture()
                add_arm(inputs, arm)
                with self.assertRaisesRegex(ValueError, "warm schedule: 0 missing, 5 extra"):
                    join_replay(**inputs)
                inputs["approved_timing_only"] += (arm,)
                with self.assertRaisesRegex(ValueError, "invalid timing-only"):
                    join_replay(**inputs)

    def test_timing_only_keys_come_from_separate_plan(self):
        inputs = fixture()
        inputs["approved_timing_only"] = ()
        with self.assertRaisesRegex(ValueError, "warm schedule: 0 missing, 5 extra"):
            join_replay(**inputs)
        remove_arm(inputs, TIMING_ONLY)
        self.assertEqual(len(join_replay(**inputs).ordered), 10)
        inputs["approved_timing_only"] = (TIMING_ONLY,)
        with self.assertRaisesRegex(ValueError, "warm schedule: 5 missing, 0 extra"):
            join_replay(**inputs)

    def test_failed_setup_keeps_explicit_skip_and_no_attempt(self):
        inputs = fixture()
        setup_id = inputs["schedule"][0].setup_id
        inputs["failed_setups"] = (FailedSetup(setup_id, QUALITY.method_id),)
        inputs["outcomes"] = tuple(
            Outcome(row.call, Status.SKIPPED, failed_setup_id=setup_id)
            if row.call.arm == QUALITY else row for row in inputs["outcomes"]
        )
        replay = join_replay(**inputs)
        self.assertIs(replay.quality_first[0].status, Status.SKIPPED)
        inputs["failed_setups"] = ()
        with self.assertRaisesRegex(ValueError, "scheduled failed setup"):
            join_replay(**inputs)

    def test_missing_and_duplicate_outcomes_fail(self):
        for missing in (True, False):
            with self.subTest(missing=missing):
                inputs = fixture()
                outcomes = inputs["outcomes"]
                inputs["outcomes"] = outcomes[:-1] if missing else outcomes + outcomes[:1]
                with self.assertRaisesRegex(ValueError, "warm outcomes: 1 missing|duplicate warm outcome"):
                    join_replay(**inputs)


if __name__ == "__main__":
    unittest.main()
