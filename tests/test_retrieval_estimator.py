from fractions import Fraction
import unittest

from retrieval.estimator import Estimate, QualityPair, ReferenceCounts, Task, _stream, estimate


def run(tasks, estimator="macro-quality", *, planned=None, seed=682):
    latency = estimator == "median-paired-latency"
    metric = {
        "macro-quality": ("definition", "top-1"),
        "micro-precision": ("references", "precision-at-100"),
        "micro-recall": ("references", "recall-at-100"),
        "median-paired-latency": ("definition", "warm-ns"),
    }[estimator]
    key = ("timing" if latency else "quality", "synthetic", "left", "right",
           *metric, "pooled", estimator)
    if planned is None:
        planned = tuple(sorted(task.task_id for task in tasks))
    return estimate(planned, tasks, seed=seed, interval_key=key)


class SyntheticEstimatorTests(unittest.TestCase):
    def test_seed_stream_matches_fabricated_replay(self):
        key = ("quality", "synthetic", "left", "right", "definition",
               "top-1", "pooled", "macro-quality")
        rng = _stream(682, key)
        self.assertEqual([rng.randrange(7) for _ in range(12)],
                         [5, 5, 6, 6, 1, 2, 4, 0, 0, 6, 1, 6])
        reverse_key = (*key[:2], key[3], key[2], *key[4:])
        other = _stream(682, reverse_key)
        self.assertNotEqual([other.randrange(7) for _ in range(12)],
                            [5, 5, 6, 6, 1, 2, 4, 0, 0, 6, 1, 6])

    def test_macro_uses_shared_draws_and_fixed_repository_sizes(self):
        tasks = (
            Task("a", "1", QualityPair(Fraction(1), Fraction(0))),
            Task("a", "2", QualityPair(Fraction(1), Fraction(0))),
            Task("b", "3", QualityPair(Fraction(0), Fraction(1))),
            Task("b", "4", QualityPair(Fraction(0), Fraction(1))),
            Task("b", "5", QualityPair(Fraction(0), Fraction(1))),
        )
        result = run(tasks)
        self.assertEqual((result.left, result.right), (Fraction(2, 5), Fraction(3, 5)))
        self.assertEqual((result.point, result.interval),
                         (Fraction(-1, 5), (Fraction(-1, 5), Fraction(-1, 5))))
        equal = tuple(Task(t.repository_id, t.task_id, QualityPair(t.observation.left, t.observation.left))
                      for t in tasks)
        self.assertEqual(run(equal).interval, (Fraction(0), Fraction(0)))

    def test_micro_recomputes_pool_on_each_draw(self):
        tasks = (
            Task("a", "1", QualityPair(ReferenceCounts(1, 1, 2), ReferenceCounts(0, 1, 2))),
            Task("a", "2", QualityPair(ReferenceCounts(1, 9, 18), ReferenceCounts(2, 2, 18))),
        )
        precision = run(tasks, "micro-precision")
        self.assertEqual(precision.counts, (ReferenceCounts(2, 10, 20), ReferenceCounts(2, 3, 20)))
        self.assertEqual(precision.point, Fraction(-7, 15))
        self.assertEqual(precision.interval, (Fraction(-8, 9), Fraction(1)))
        recall = run(tasks, "micro-recall")
        self.assertEqual(recall.point, Fraction(0))
        self.assertEqual(recall.interval, (Fraction(-1, 18), Fraction(1, 2)))

    def test_undefined_micro_draw_keeps_point(self):
        tasks = (
            Task("a", "1", QualityPair(ReferenceCounts(0, 0, 2), ReferenceCounts(0, 1, 2))),
            Task("a", "2", QualityPair(ReferenceCounts(1, 1, 2), ReferenceCounts(0, 1, 2))),
        )
        outcome = run(tasks, "micro-precision")
        self.assertEqual((outcome.point, outcome.interval, outcome.status),
                         (Fraction(1), None, "undefined-draw"))
        empty = run(tasks[:1], "micro-precision")
        self.assertEqual((empty.left, empty.right, empty.status), (None, Fraction(0), "empty-pooled-return"))

    def test_signed_latency_reorders_and_retains_exclusions(self):
        tasks = (
            Task("a", "1", Fraction(-400)),
            Task("a", "2", Fraction(100)),
            Task("b", "3", Fraction(-200)),
            Task("b", "4", Fraction(300)),
            Task("b", "5"),
        )
        outcome = run(tasks, "median-paired-latency")
        self.assertEqual(outcome, run(tuple(reversed(tasks)), "median-paired-latency"))
        self.assertEqual((outcome.planned_tasks, outcome.contributing_tasks), (5, 4))
        self.assertEqual((outcome.point, outcome.interval),
                         (Fraction(-50), (Fraction(-300), Fraction(200))))

    def test_singleton_keeps_point_and_empty_is_unavailable(self):
        singleton = run((Task("a", "1", Fraction(-3, 2)),), "median-paired-latency")
        self.assertEqual(singleton, Estimate(1, 1, Fraction(-3, 2), None, "singleton-repository"))
        self.assertEqual(run(()), Estimate(0, 0, None, None, "no-contributing-tasks"))

    def test_explicit_policy_gates_preserve_planned_denominator(self):
        valid = Task("a", "1", QualityPair(Fraction(1), Fraction(0)))
        for gate in ("baseline-eligibility", "window-ties", "empty-reference", "partial-outcome"):
            with self.subTest(gate=gate):
                result = run((valid, Task("b", "2", gate=gate)))
                self.assertEqual(result, Estimate(2, 0, None, None, gate))

    def test_rejects_bad_roster_or_untyped_observations(self):
        valid = Task("a", "1", QualityPair(Fraction(1), Fraction(0)))
        invalid = (
            ((valid,), ("2",)),
            ((valid, valid), ("1",)),
            ((Task("é", "1", valid.observation),), ("1",)),
            ((Task("a", "1"),), ("1",)),
            ((Task("a", "1", QualityPair(True, Fraction(0))),), ("1",)),
            ((Task("a", "1", valid.observation, "partial-outcome"),), ("1",)),
        )
        for tasks, planned in invalid:
            with self.subTest(tasks=tasks, planned=planned), self.assertRaises(ValueError):
                run(tasks, planned=planned)
        with self.assertRaises(ValueError):
            run((valid,), seed=True)
        with self.assertRaises(ValueError):
            run((Task("a", "1", QualityPair(ReferenceCounts(0, 1, 0), ReferenceCounts(0, 1, 0))),),
                "micro-recall")
        with self.assertRaises(ValueError):
            run((Task("a", "1", QualityPair(ReferenceCounts(0, 1, 2), ReferenceCounts(0, 1, 3))),),
                "micro-recall")


if __name__ == "__main__":
    unittest.main()
