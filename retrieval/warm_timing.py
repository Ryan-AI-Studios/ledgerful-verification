"""Exact timing arithmetic for generated five-repetition replay controls."""

from fractions import Fraction


METHODS = ("left", "right")
REPETITIONS = range(1, 6)
OUTCOMES = ("completed", "failure", "timeout", "not_attempted")
FIELDS = {"task", "operation", "rep", "method", "status", "ns"}


def exact_median(values):
    ordered = sorted(values)
    middle = len(ordered) // 2
    if not ordered:
        return None
    if len(ordered) % 2:
        return Fraction(ordered[middle])
    return Fraction(ordered[middle - 1] + ordered[middle], 2)


def measure(rows, task, operation):
    if type(rows) is not list or any(type(key) is not str or not key for key in (task, operation)):
        raise ValueError("invalid timing input")
    keyed = {}
    for row in rows:
        if type(row) is not dict or set(row) != FIELDS:
            raise ValueError("invalid timing row")
        if any(type(row[key]) is not str or not row[key] for key in ("task", "operation")):
            raise ValueError("invalid task or operation")
        if type(row["rep"]) is not int or row["rep"] not in REPETITIONS:
            raise ValueError("invalid repetition")
        method, status, ns = row["method"], row["status"], row["ns"]
        if type(method) is not str or method not in METHODS or type(status) is not str or status not in OUTCOMES:
            raise ValueError("invalid method or outcome")
        if status == "completed" and (type(ns) is not int or ns < 0):
            raise ValueError("invalid completed nanoseconds")
        if status != "completed" and ns is not None:
            raise ValueError("incomplete call in timing sample")
        key = (row["task"], row["operation"], row["rep"], method)
        if key in keyed:
            raise ValueError("duplicate scheduled call")
        keyed[key] = row

    completed = {method: {} for method in METHODS}
    for method in METHODS:
        for rep in REPETITIONS:
            observed = keyed.get((task, operation, rep, method))
            if observed is None:
                raise ValueError("missing scheduled call outcome")
            if observed["status"] == "completed":
                completed[method][rep] = observed["ns"]

    left, right = completed["left"], completed["right"]
    common = sorted(left.keys() & right.keys())
    paired = None
    if len(common) >= 3:
        paired = exact_median(left[rep] for rep in common) - exact_median(right[rep] for rep in common)
    standalone = {method: exact_median(times.values()) for method, times in completed.items()}
    return common, paired, standalone
