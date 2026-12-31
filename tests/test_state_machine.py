"""Validation tests for the Step Functions state machine definition."""

from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path
from typing import Any

import pytest

ASL_PATH = Path(__file__).resolve().parent.parent / "infra" / "state_machine.asl.json"
VALID_STATE_TYPES = {"Task", "Choice", "Pass", "Wait", "Succeed", "Fail", "Parallel", "Map"}
TERMINAL_TYPES = {"Succeed", "Fail"}
PLACEHOLDER_RE = re.compile(r"^\$\{[a-z][a-z0-9_]*\}$")
EXPECTED_PLACEHOLDERS = {
    "${detect_lambda_arn}",
    "${contain_lambda_arn}",
    "${rollback_lambda_arn}",
}


def _load_asl() -> dict[str, Any]:
    data = json.loads(ASL_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _choice_targets(rule: dict[str, Any]) -> list[str]:
    targets: list[str] = []
    if "Next" in rule:
        targets.append(rule["Next"])
    for key in ("And", "Or"):
        if key in rule:
            for sub in rule[key]:
                targets.extend(_choice_targets(sub))
    if "Not" in rule:
        targets.extend(_choice_targets(rule["Not"]))
    return targets


def _transitions(state: dict[str, Any]) -> list[str]:
    targets: list[str] = []
    if "Next" in state:
        targets.append(state["Next"])
    if state.get("Type") == "Choice":
        for rule in state.get("Choices", []):
            targets.extend(_choice_targets(rule))
        if "Default" in state:
            targets.append(state["Default"])
    for catch in state.get("Catch", []):
        if "Next" in catch:
            targets.append(catch["Next"])
    return targets


def _is_terminal(state: dict[str, Any]) -> bool:
    return state.get("Type") in TERMINAL_TYPES or state.get("End") is True


def _reachable_states(definition: dict[str, Any]) -> set[str]:
    states = definition["States"]
    visited: set[str] = set()
    queue: deque[str] = deque([definition["StartAt"]])
    while queue:
        name = queue.popleft()
        if name in visited or name not in states:
            continue
        visited.add(name)
        for target in _transitions(states[name]):
            if target not in visited:
                queue.append(target)
    return visited


def _evaluate_choice_rule(rule: dict[str, Any], payload: dict[str, Any]) -> bool:
    if "And" in rule:
        return all(_evaluate_choice_rule(sub, payload) for sub in rule["And"])
    if "Or" in rule:
        return any(_evaluate_choice_rule(sub, payload) for sub in rule["Or"])
    if "Not" in rule:
        return not _evaluate_choice_rule(rule["Not"], payload)

    path = rule["Variable"]
    assert path.startswith("$.")
    current: Any = payload
    present = True
    for part in path[2:].split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            present = False
            current = None
            break

    if "IsPresent" in rule:
        return present is rule["IsPresent"]
    if not present:
        return False
    if "IsNull" in rule:
        return (current is None) is rule["IsNull"]
    if "BooleanEquals" in rule:
        return isinstance(current, bool) and current is rule["BooleanEquals"]
    if "NumericEquals" in rule:
        return (
            isinstance(current, (int, float))
            and not isinstance(current, bool)
            and current == rule["NumericEquals"]
        )
    if "NumericGreaterThan" in rule:
        return (
            isinstance(current, (int, float))
            and not isinstance(current, bool)
            and current > rule["NumericGreaterThan"]
        )
    raise AssertionError(f"Unsupported choice operator in rule: {rule}")


def _next_for_choice(state: dict[str, Any], payload: dict[str, Any]) -> str:
    for rule in state["Choices"]:
        if _evaluate_choice_rule(rule, payload):
            target: str = rule["Next"]
            return target
    default: str = state["Default"]
    return default


def _lambda_tasks(definition: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        name: state for name, state in definition["States"].items() if state.get("Type") == "Task"
    }


def test_asl_is_valid_json_with_required_top_level_keys() -> None:
    definition = _load_asl()
    assert isinstance(definition.get("StartAt"), str)
    assert definition["StartAt"]
    states = definition.get("States")
    assert isinstance(states, dict)
    assert len(states) > 0
    assert definition["StartAt"] in states


def test_every_state_has_valid_type_and_links_to_existing_states() -> None:
    definition = _load_asl()
    states = definition["States"]

    for name, state in states.items():
        state_type = state.get("Type")
        assert state_type in VALID_STATE_TYPES, f"{name} has invalid Type {state_type!r}"

        if state_type == "Choice":
            assert state.get("Choices"), f"{name} must define Choices"
            assert isinstance(state.get("Default"), str), f"{name} must define Default"
            assert "End" not in state, f"Choice state {name} cannot have End"
            assert "Next" not in state, f"Choice state {name} cannot have Next"
        elif state_type in TERMINAL_TYPES:
            assert "Next" not in state, f"Terminal state {name} cannot have Next"
            assert "End" not in state, f"Terminal state {name} cannot have End"
            if state_type == "Fail":
                assert state.get("Error"), f"Fail state {name} must define Error"
                assert state.get("Cause"), f"Fail state {name} must define Cause"
        else:
            has_next = isinstance(state.get("Next"), str)
            has_end = state.get("End") is True
            assert has_next != has_end, f"{name} must have exactly one of Next or End: true"

        for target in _transitions(state):
            assert target in states, f"{name} links to unknown state {target!r}"


def test_all_states_are_reachable_and_can_terminate() -> None:
    definition = _load_asl()
    states = definition["States"]

    reachable = _reachable_states(definition)
    unreachable = set(states) - reachable
    assert not unreachable, f"Unreachable states: {sorted(unreachable)}"

    # Reverse reachability check: every state must have a path to a terminal state.
    can_terminate = {name for name, state in states.items() if _is_terminal(state)}
    assert can_terminate, "State machine must have at least one terminal state"

    changed = True
    while changed:
        changed = False
        for name, state in states.items():
            if name in can_terminate:
                continue
            if any(target in can_terminate for target in _transitions(state)):
                can_terminate.add(name)
                changed = True

    trapped = set(states) - can_terminate
    assert not trapped, f"States with no path to termination: {sorted(trapped)}"


def test_every_lambda_task_has_retry_and_catch() -> None:
    definition = _load_asl()
    states = definition["States"]
    tasks = _lambda_tasks(definition)

    assert set(tasks) == {"DetectObject", "ContainWriter", "RollbackObjects"}

    for name, task in tasks.items():
        resource = task.get("Resource")
        assert isinstance(resource, str)
        assert PLACEHOLDER_RE.match(resource), f"{name} Resource must be a Terraform placeholder"

        retries = task.get("Retry")
        assert isinstance(retries, list) and retries, f"{name} must define Retry"
        for rule in retries:
            errors = rule.get("ErrorEquals")
            assert isinstance(errors, list) and errors, f"{name} Retry missing ErrorEquals"
            assert isinstance(rule.get("IntervalSeconds"), int) and rule["IntervalSeconds"] > 0
            assert isinstance(rule.get("MaxAttempts"), int) and rule["MaxAttempts"] > 0
            backoff = rule.get("BackoffRate")
            assert isinstance(backoff, (int, float)) and backoff >= 1.0

        catches = task.get("Catch")
        assert isinstance(catches, list) and catches, f"{name} must define Catch"
        assert any("States.ALL" in rule.get("ErrorEquals", []) for rule in catches), (
            f"{name} Catch must include States.ALL"
        )
        for rule in catches:
            errors = rule.get("ErrorEquals")
            assert isinstance(errors, list) and errors, f"{name} Catch missing ErrorEquals"
            assert rule.get("Next") in states, f"{name} Catch Next must reference a real state"
            assert rule.get("ResultPath") == "$.error"


def test_task_resource_placeholders_match_expected_variables() -> None:
    definition = _load_asl()
    resources = {task["Resource"] for task in _lambda_tasks(definition).values()}
    assert resources == EXPECTED_PLACEHOLDERS


def test_containment_runs_before_rollback_and_passes_incident_payload() -> None:
    definition = _load_asl()
    states = definition["States"]

    assert states["DetectObject"]["Next"] == "CheckIncident"
    assert states["ContainWriter"]["Next"] == "RollbackObjects"
    assert states["RollbackObjects"]["Next"] == "CheckRollbackOutcome"

    assert states["DetectObject"]["ResultPath"] == "$.detection"
    assert states["ContainWriter"]["Parameters"] == {"incident.$": "$.detection.incident"}
    assert states["ContainWriter"]["ResultPath"] == "$.containment"
    assert states["RollbackObjects"]["Parameters"] == {
        "incident.$": "$.detection.incident",
        "containment.$": "$.containment",
    }
    assert states["RollbackObjects"]["ResultPath"] == "$.rollback"


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"detection": {"status": "scored", "incident": None}}, "NoIncident"),
        ({"detection": {"status": "ignored"}}, "NoIncident"),
        (
            {
                "detection": {
                    "status": "scored",
                    "incident": {"incident_id": "inc-123", "principal": "arn:aws:iam::1:user/a"},
                }
            },
            "ContainWriter",
        ),
    ],
)
def test_check_incident_choice_routing(payload: dict[str, Any], expected: str) -> None:
    definition = _load_asl()
    assert _next_for_choice(definition["States"]["CheckIncident"], payload) == expected


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (
            {"rollback": {"failed_count": 0, "unresolved_count": 0, "all_succeeded": True}},
            "ResponseComplete",
        ),
        ({"rollback": {}}, "PartialResponse"),
        ({"rollback": {"failed_count": 0}}, "PartialResponse"),
        (
            {"rollback": {"failed_count": 2, "unresolved_count": 0, "all_succeeded": False}},
            "PartialResponse",
        ),
        (
            {"rollback": {"failed_count": 0, "unresolved_count": 1, "all_succeeded": False}},
            "PartialResponse",
        ),
        (
            {"rollback": {"failed_count": 0, "unresolved_count": 1, "all_succeeded": True}},
            "PartialResponse",
        ),
    ],
)
def test_check_rollback_outcome_choice_routing(payload: dict[str, Any], expected: str) -> None:
    definition = _load_asl()
    assert _next_for_choice(definition["States"]["CheckRollbackOutcome"], payload) == expected


def test_every_task_error_catch_leads_to_a_fail_state() -> None:
    definition = _load_asl()
    states = definition["States"]
    for name, task in _lambda_tasks(definition).items():
        for rule in task["Catch"]:
            target = states[rule["Next"]]
            assert target["Type"] == "Fail", f"{name} Catch target {rule['Next']} must be Fail"


def test_detection_retries_burst_state_conflicts() -> None:
    retries = _load_asl()["States"]["DetectObject"]["Retry"]
    matching = [rule for rule in retries if "BurstStateConflict" in rule["ErrorEquals"]]
    assert len(matching) == 1
    assert matching[0]["JitterStrategy"] == "FULL"


def test_only_detection_retries_ambiguous_runtime_loss() -> None:
    tasks = _lambda_tasks(_load_asl())
    ambiguous = {"States.Timeout", "Lambda.Unknown", "Sandbox.Timedout"}
    for name, task in tasks.items():
        errors = {error for retry in task["Retry"] for error in retry["ErrorEquals"]}
        if name == "DetectObject":
            assert ambiguous <= errors
        else:
            assert not ambiguous & errors
