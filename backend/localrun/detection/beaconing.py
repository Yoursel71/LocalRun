from __future__ import annotations

import statistics
from collections import defaultdict
from dataclasses import dataclass

from ..models import NormalizedEvent

# A sandbox run is minutes long, not the hours/days the beaconing literature assumes.
# These thresholds are tuned to be a corroborating signal only -- REGULAR_BEACON_INTERVAL
# must never stand alone (enforced by keeping it in the "weak" rule sets in
# correlations.py and baseline.py), never a standalone verdict driver.
MIN_BEACON_OBSERVATIONS = 5
MAX_COEFFICIENT_OF_VARIATION = 0.15


@dataclass(frozen=True)
class BeaconCandidate:
    process_pid: int
    destination: str
    observation_count: int
    mean_interval_seconds: float
    coefficient_of_variation: float
    event_ids: list[int]


def detect_beacon_candidates(events: list[NormalizedEvent]) -> list[BeaconCandidate]:
    """Find (pid, destination) pairs with several connections at a strikingly regular interval."""
    by_key: dict[tuple[int, str], list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        if event.category != "network" or not event.process_pid:
            continue
        destination = event.domain or event.dst_ip
        if not destination:
            continue
        by_key[(event.process_pid, destination)].append(event)

    candidates: list[BeaconCandidate] = []
    for (pid, destination), rows in by_key.items():
        ordered = sorted(rows, key=lambda item: item.timestamp)
        if len(ordered) < MIN_BEACON_OBSERVATIONS:
            continue
        intervals = [
            (later.timestamp - earlier.timestamp).total_seconds()
            for earlier, later in zip(ordered, ordered[1:])
        ]
        intervals = [value for value in intervals if value > 0]
        if len(intervals) < MIN_BEACON_OBSERVATIONS - 1:
            continue
        mean = statistics.fmean(intervals)
        if mean <= 0:
            continue
        coefficient_of_variation = statistics.pstdev(intervals) / mean
        if coefficient_of_variation <= MAX_COEFFICIENT_OF_VARIATION:
            candidates.append(BeaconCandidate(
                process_pid=pid, destination=destination, observation_count=len(ordered),
                mean_interval_seconds=round(mean, 3), coefficient_of_variation=round(coefficient_of_variation, 4),
                event_ids=[row.id for row in ordered],
            ))
    return candidates
