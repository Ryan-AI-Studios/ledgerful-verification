"""Generated-only tests for the five-repetition timing join."""

from fractions import Fraction
import unittest

from retrieval.warm_timing import exact_median, measure


def fixture(method, values):
    """Materialize the generated schedule, including unattempted fixture calls."""
    return [dict(task="a", operation="definition", rep=rep, method=method,
                 status="not_attempted" if ns is None else "completed", ns=ns)
            for rep, ns in enumerate(values, 1)]


class TimingControls(unittest.TestCase):
    def test_difference_of_medians_not_median_of_differences(self):
        rows = fixture("left", (0, 10, 11, None, None)) + fixture("right", (0, 1, 20, None, None))
        common, paired, _ = measure(rows, "a", "definition")
        self.assertEqual((common, paired), ([1, 2, 3], Fraction(9)))
        self.assertEqual(exact_median([0, 9, -9]), 0)

    def test_common_set_and_fractional_even_medians(self):
        rows = fixture("left", (0, 1, 4, 8, 100)) + fixture("right", (0, 0, 2, 2, None))
        rows[-1]["status"] = "timeout"
        rows += [dict(rows[-1], task="b", status="completed", ns=999)]
        common, paired, standalone = measure(rows, "a", "definition")
        self.assertEqual(common, [1, 2, 3, 4])
        self.assertEqual(paired, Fraction(3, 2))
        self.assertEqual(standalone, {"left": Fraction(4), "right": Fraction(1)})

    def test_insufficient_pair_preserves_standalone_measurements(self):
        rows = fixture("left", (5, 8, 9, None, None)) + fixture("right", (6, 7, None, None, None))
        rows[7]["status"] = "failure"
        rows += [dict(rows[7], operation="references", status="completed", ns=9)]
        common, paired, standalone = measure(rows, "a", "definition")
        self.assertEqual((common, paired), ([1, 2], None))
        self.assertEqual(standalone, {"left": Fraction(8), "right": Fraction(13, 2)})

    def test_missing_duplicate_and_malformed_rows_refuse(self):
        rows = fixture("left", (0, 10, 11, None, None)) + fixture("right", (0, 1, 20, None, None))
        for invalid in (rows[:-1], rows + [rows[0]], [dict(rows[0], rep=True)] + rows[1:],
                        [dict(rows[0], ns=True)] + rows[1:],
                        [dict(rows[0], status="timeout")] + rows[1:]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                measure(invalid, "a", "definition")


if __name__ == "__main__":
    unittest.main()
