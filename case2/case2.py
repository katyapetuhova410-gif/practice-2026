"""Восстановление маршрутов заявок и переходов между действиями."""

from __future__ import annotations

import csv
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

FOLDER = Path(__file__).resolve().parent
INPUT = FOLDER / "students.csv"
VARIANTS_OUTPUT = FOLDER / "variants.csv"
TRANSITIONS_OUTPUT = FOLDER / "student_transitions.csv"
FREQUENCIES_OUTPUT = FOLDER / "transition_frequencies.csv"
REQUIRED_COLUMNS = {"ProcessInstanceId", "EventId", "EventIndex", "ActivityName", "EventType", "Timestamp"}
EXPECTED_EVENT_TYPES = {"process_started", "task_completed", "process_completed"}


def load_processes(path: Path) -> dict[str, list[dict[str, object]]]:
    """Read and validate the event log, then order each case by numeric EventIndex."""
    processes: dict[str, list[dict[str, object]]] = defaultdict(list)
    event_ids: set[str] = set()

    try:
        with path.open("r", encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(reader.fieldnames):
                missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
                raise ValueError(f"В журнале отсутствуют обязательные столбцы: {', '.join(sorted(missing))}")

            for line_number, row in enumerate(reader, start=2):
                pid = (row.get("ProcessInstanceId") or "").strip()
                event_id = (row.get("EventId") or "").strip()
                activity = (row.get("ActivityName") or "").strip()
                event_type = (row.get("EventType") or "").strip()
                if not pid or not event_id or not activity:
                    raise ValueError(f"Пустой идентификатор или название действия в строке {line_number}")
                if event_id in event_ids:
                    raise ValueError(f"Повтор EventId {event_id} в строке {line_number}")
                event_ids.add(event_id)
                if event_type not in EXPECTED_EVENT_TYPES:
                    raise ValueError(f"Неизвестный EventType {event_type!r} в строке {line_number}")

                try:
                    index = int((row.get("EventIndex") or "").strip())
                    timestamp = datetime.fromisoformat((row.get("Timestamp") or "").strip())
                except ValueError as error:
                    raise ValueError(f"Некорректный EventIndex или Timestamp в строке {line_number}: {error}") from error
                if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                    raise ValueError(f"У Timestamp нет часового пояса в строке {line_number}")

                event = dict(row)
                event["_index"] = index
                event["_time"] = timestamp
                event["ActivityName"] = activity
                event["EventType"] = event_type
                processes[pid].append(event)
    except OSError as error:
        raise OSError(f"Не удалось прочитать {path.name}: {error}") from error

    for pid, events in processes.items():
        events.sort(key=lambda event: event["_index"])
        indexes = [event["_index"] for event in events]
        if indexes != list(range(1, len(events) + 1)):
            raise ValueError(f"EventIndex в заявке {pid} повторяется или не идёт подряд с 1")
        if events[0]["EventType"] != "process_started":
            raise ValueError(f"Первое событие заявки {pid} не является process_started")
        if events[-1]["EventType"] != "process_completed":
            raise ValueError(f"Последнее событие заявки {pid} не является process_completed")
        if sum(event["EventType"] == "process_started" for event in events) != 1:
            raise ValueError(f"В заявке {pid} найдено не ровно одно событие process_started")
        if sum(event["EventType"] == "process_completed" for event in events) != 1:
            raise ValueError(f"В заявке {pid} найдено не ровно одно событие process_completed")
        if any(events[i]["_time"] > events[i + 1]["_time"] for i in range(len(events) - 1)):
            raise ValueError(f"Timestamp противоречит EventIndex в заявке {pid}")

    return dict(processes)


def analyse(processes: dict[str, list[dict[str, object]]]) -> dict[str, object]:
    """Count complete routes, adjacent transitions, activities, and repeated cases."""
    route_cases: Counter[tuple[str, ...]] = Counter()
    transition_counts: Counter[tuple[str, str]] = Counter()
    transition_cases: dict[tuple[str, str], set[str]] = defaultdict(set)
    activity_counts: Counter[str] = Counter()
    repeated_activity_cases = 0

    for pid, events in processes.items():
        route = tuple(str(event["ActivityName"]) for event in events)
        route_cases[route] += 1
        activity_counts.update(route)
        if len(route) != len(set(route)):
            repeated_activity_cases += 1

        # Only adjacent events from this same process can form a transition.
        for left, right in zip(route, route[1:]):
            pair = (left, right)
            transition_counts[pair] += 1
            transition_cases[pair].add(pid)

    ordered_routes = sorted(route_cases.items(), key=lambda item: (-item[1], item[0]))
    ordered_transitions = sorted(transition_counts.items(), key=lambda item: (-item[1], item[0]))
    return {
        "route_cases": route_cases,
        "ordered_routes": ordered_routes,
        "transition_counts": transition_counts,
        "transition_cases": transition_cases,
        "ordered_transitions": ordered_transitions,
        "activity_counts": activity_counts,
        "repeated_activity_cases": repeated_activity_cases,
        "total_events": sum(len(events) for events in processes.values()),
        "total_transition_occurrences": sum(transition_counts.values()),
    }


def write_outputs(processes: dict[str, list[dict[str, object]]], results: dict[str, object]) -> None:
    """Write stable, UTF-8 CSV summaries. Source students.csv is read-only."""
    ordered_routes = results["ordered_routes"]
    total_cases = len(processes)
    with VARIANTS_OUTPUT.open("w", encoding="utf-8-sig", newline="") as target:
        writer = csv.writer(target)
        writer.writerow(["Variant", "Route", "NumberOfCases", "Share"])
        for number, (route, count) in enumerate(ordered_routes, start=1):
            writer.writerow([f"V{number:02d}", " > ".join(route), count, f"{count / total_cases:.3f}"])

    ordered_transitions = results["ordered_transitions"]
    with TRANSITIONS_OUTPUT.open("w", encoding="utf-8-sig", newline="") as target:
        writer = csv.writer(target)
        writer.writerow(["SourceActivity", "TargetActivity"])
        for source, destination in sorted(results["transition_counts"]):
            writer.writerow([source, destination])

    with FREQUENCIES_OUTPUT.open("w", encoding="utf-8-sig", newline="") as target:
        writer = csv.writer(target)
        writer.writerow(["SourceActivity", "TargetActivity", "TransitionCount", "CaseCount", "ShareOfTransitions"])
        total = results["total_transition_occurrences"]
        for (source, destination), count in ordered_transitions:
            writer.writerow([
                source,
                destination,
                count,
                len(results["transition_cases"][(source, destination)]),
                f"{count / total:.4f}",
            ])


def main() -> int:
    try:
        processes = load_processes(INPUT)
        results = analyse(processes)
        write_outputs(processes, results)
    except (OSError, ValueError, csv.Error) as error:
        print(f"Ошибка анализа: {error}", file=sys.stderr)
        return 1

    print(f"Заявок обработано: {len(processes)}")
    print(f"Событий обработано: {results['total_events']}")
    print(f"Различных активностей: {len(results['activity_counts'])}")
    print(f"Различных маршрутов: {len(results['ordered_routes'])}")
    print(f"Уникальных переходов: {len(results['transition_counts'])}")
    print(f"Всего наблюдений переходов: {results['total_transition_occurrences']}")
    print(f"Заявок с повтором активности: {results['repeated_activity_cases']}")
    print("Маршруты:")
    for number, (route, count) in enumerate(results["ordered_routes"], start=1):
        print(f"  V{number:02d}: {count} заявок ({count / len(processes):.1%})")
    print(f"Созданы: {VARIANTS_OUTPUT.name}, {TRANSITIONS_OUTPUT.name}, {FREQUENCIES_OUTPUT.name}")
    print("Исходный students.csv не изменяется.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
