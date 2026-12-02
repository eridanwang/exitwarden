"""The lab's scenarios: the registry, the report, what a scenario receives, and the run.

A scenario is a function in one of the modules of _MODULES that receives a Context and reports
checks. @scenario(order=N) registers it; the scenarios run, and `run.py --list` prints them, in
the order of those numbers. The report gives the time each scenario took, and the whole run's.
The helpers that scenarios share are in common.
"""

from __future__ import annotations

import importlib
import os
import time
import traceback

import lab as L

LAB = L.LAB
_MODULES = ("scen_configs", "scen_deploy", "scen_killswitch", "scen_network", "scen_panel", "scen_leak",
            "scen_reliability", "scen_panel2", "scen_lab", "scen_publish")
_SCENARIOS = {}                           # order -> scenario


def scenario(order: int):
    """Register the decorated function as the scenario that runs at position `order`. The numbers
    go in steps of 10, which leaves room between two scenarios; uninstall and takeover_from_pihy2
    are at 900 and 950 because they take the deployment away, and the scenarios after them start
    on a machine without exitwarden."""
    def register(function):
        if order in _SCENARIOS:
            raise ValueError(f"scenario order {order} is taken by {_SCENARIOS[order].__name__}")
        _SCENARIOS[order] = function
        return function
    return register


def _registered() -> list:
    """Every scenario, in run order."""
    for module in _MODULES:
        importlib.import_module(module)
    return [_SCENARIOS[order] for order in sorted(_SCENARIOS)]


def names() -> list:
    return [f.__name__ for f in _registered()]


class Report:
    def __init__(self, verbose: bool):
        self.verbose = verbose
        self.failed = []
        self.gaps = []
        self.passed = 0

    def check(self, name: str, condition, detail="") -> bool:
        if condition:
            self.passed += 1
            print(f"  ok   {name}", flush=True)
        else:
            self.failed.append(name)
            print(f"  FAIL {name}" + (f": {detail}" if detail != "" else ""), flush=True)
        return bool(condition)

    def note(self, text: str) -> None:
        print(f"       {text}", flush=True)

    def gap(self, name: str, present, detail="") -> None:
        """A weakness the lab demonstrates and the product does not close yet. It is listed, not
        counted as a failure; once it stops showing, this fails so that it becomes a check."""
        if present:
            self.gaps.append(name)
            print(f"  gap  {name}", flush=True)
        else:
            self.failed.append(name)
            print(f"  FAIL no longer shows, make it a check: {name}" + (f": {detail}" if detail != "" else ""), flush=True)


class Context:
    _lab = None

    def __init__(self, mihomo: str, archive: str, report: Report):
        self.mihomo = mihomo
        self.archive = archive
        self.report = report
        self.check = report.check
        self.note = report.note
        self.gap = report.gap

    @property
    def lab(self):
        """The network of machines, built when the first scenario asks for it."""
        if Context._lab is None:
            Context._lab = L.Lab(self.mihomo, self.archive, self.report.verbose)
        return Context._lab


def _duration(seconds: float) -> str:
    minutes, seconds = divmod(round(seconds), 60)
    return f"{minutes} min {seconds} s" if minutes else f"{seconds} s"


def main(mihomo: str, archive: str, options) -> int:
    """Run the scenarios that `options` names, or all of them, against the mihomo binary
    `mihomo`, unpacked from the release archive `archive`."""
    os.environ["EXITWARDEN_DIR"] = os.path.join(LAB, "scratch", "state")
    os.environ["EXITWARDEN_LOG_DIR"] = os.path.join(LAB, "scratch", "log")
    report = Report(options.verbose)
    wanted = [f for f in _registered() if not options.names or f.__name__ in options.names]
    unknown = set(options.names) - set(names())
    if unknown:
        print("unknown scenario: " + ", ".join(sorted(unknown)))
        return 2
    started = time.monotonic()
    for function in wanted:
        print(f"== {function.__name__}: {(function.__doc__ or '').strip().splitlines()[0]}", flush=True)
        began = time.monotonic()
        try:
            function(Context(mihomo, archive, report))
        except Exception:
            report.check("the scenario ran to its end", False, traceback.format_exc())
        report.note(f"({_duration(time.monotonic() - began)})")
    print()
    took = _duration(time.monotonic() - started)
    if report.failed:
        print(f"FAILED ({len(report.failed)} of {report.passed + len(report.failed)}, in {took}): "
              + "; ".join(report.failed))
        return 1
    print(f"ALL PASS ({report.passed} checks in {took})"
          + (f", {len(report.gaps)} known gaps: " + "; ".join(report.gaps) if report.gaps else ""))
    return 0
