"""Lifecycle vocabularies stored as plain strings in the database.

Every member's stored value is simply its name in lower case, so the
members are declared with ``auto()`` and the base class derives the value.
The classes carry comments rather than docstrings because a docstring would
be published as the enum's description in the API schema.
"""

from enum import Enum, auto


class _LowercaseName(str, Enum):
    """String enum whose value is the member name, lower-cased."""

    @staticmethod
    def _generate_next_value_(name, start, count, last_values):
        return name.lower()


class FindingStatus(_LowercaseName):
    # Triage state of a single finding.
    OPEN = auto()
    FALSE_POSITIVE = auto()
    ACCEPTED_RISK = auto()
    RESOLVED = auto()
    REOPENED = auto()


class JobStatus(_LowercaseName):
    # State of one tool job inside a check.
    QUEUED = auto()
    RUNNING = auto()
    COMPLETE = auto()
    ERROR = auto()


class RuntimeStatus(_LowercaseName):
    # State of the throwaway app instance started for live probing.
    BUILDING = auto()
    STARTING = auto()
    READY = auto()
    STOPPED = auto()
    ERROR = auto()


class QueueJobType(_LowercaseName):
    # Kinds of work item placed on the job queue.
    PREPARE_SCAN = auto()
    RUN_TOOL = auto()
    RUN_DAST = auto()


class ScanStatus(_LowercaseName):
    # Stages a check moves through, in roughly chronological order.
    # Waiting to start, or held for a human decision.
    QUEUED = auto()
    AWAITING_APPROVAL = auto()
    DENIED = auto()
    # In flight.
    CHECKING_OUT = auto()
    INDEXING = auto()
    SCANNING_CODE = auto()
    BUILDING_APP = auto()
    LAUNCHING_APP = auto()
    SCANNING_RUNTIME = auto()
    NORMALIZING_RESULTS = auto()
    PUBLISHING_RESULTS = auto()
    # Terminal.
    PASSED = auto()
    FAILED = auto()
    CANCELED = auto()
    ERROR = auto()
