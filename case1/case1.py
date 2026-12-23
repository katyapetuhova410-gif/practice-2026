"""Поиск нетипичного поведения заявок в учебном журнале ELMA."""

from __future__ import annotations

import csv
import math
import sys
from collections import Counter, defaultdict
from datetime import datetime, time, timedelta
from pathlib import Path

CUTOFF = datetime.fromisoformat("2026-07-01T00:00:00+03:00")
INPUT = Path(__file__).with_name("students.csv")
OUTPUT = Path(__file__).with_name("anomalies.csv")
REQUIRED_COLUMNS = {"ProcessInstanceId", "EventIndex", "EventType", "TaskId", "Timestamp", "ActivityName"}


def parse_timestamp(value: str) -> datetime:
    """Read an ISO timestamp and reject values without an explicit time zone."""
    result = datetime.fromisoformat(value)
    if result.tzinfo is None or result.utcoffset() is None:
        raise ValueError(f"Timestamp has no timezone: {value!r}")
    return result


def working_hours(start: datetime, end: datetime) -> float:
    """Count overlap with Monday-Friday, 09:00-18:00 in the event timezone."""
    if end <= start:
        return 0.0
    total_seconds = 0.0
    day = start.date()
    while day <= end.date():
        if day.weekday() < 5:
            opening = datetime.combine(day, time(9), tzinfo=start.tzinfo)
            closing = datetime.combine(day, time(18), tzinfo=start.tzinfo)
            left, right = max(start, opening), min(end, closing)
            if right > left:
                total_seconds += (right - left).total_seconds()
        day += timedelta(days=1)
    return total_seconds / 3600


def percentile(sorted_values: list[float], fraction: float) -> float:
    """Linearly interpolated percentile (same definition used for every activity)."""
    if not sorted_values:
        raise ValueError("Cannot calculate a percentile from an empty list")
    position = (len(sorted_values) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return sorted_values[lower]
    return sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * (position - lower)


def read_events(path: Path) -> dict[str, list[dict[str, object]]]:
    """Validate the CSV, parse fields used by the analysis, and group by process."""
    processes: dict[str, list[dict[str, object]]] = defaultdict(list)
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(reader.fieldnames):
                missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
                raise ValueError(f"Missing required columns: {', '.join(sorted(missing))}")
            for line_number, row in enumerate(reader, start=2):
                pid = (row.get("ProcessInstanceId") or "").strip()
                if not pid:
                    raise ValueError(f"Empty ProcessInstanceId at CSV line {line_number}")
                try:
                    index = int(row["EventIndex"])
                    timestamp = parse_timestamp((row.get("Timestamp") or "").strip())
                except (TypeError, ValueError) as error:
                    raise ValueError(f"Invalid index or timestamp at CSV line {line_number}: {error}") from error
                event = dict(row)
                event["_index"] = index
                event["_time"] = timestamp
                processes[pid].append(event)
    except OSError as error:
        raise OSError(f"Cannot read {path}: {error}") from error

    for pid, events in processes.items():
        events.sort(key=lambda event: event["_index"])
        indexes = [event["_index"] for event in events]
        if len(indexes) != len(set(indexes)):
            raise ValueError(f"Duplicate EventIndex in process {pid}")
    return processes


def analyze(processes: dict[str, list[dict[str, object]]]) -> tuple[list[dict[str, str]], dict[str, object]]:
    anomalies: list[dict[str, str]] = []
    task_durations: list[dict[str, object]] = []
    completed_routes: dict[str, tuple[str, ...]] = {}
    counts = Counter()

    def add(pid: str, kind: str, explanation: str) -> None:
        anomalies.append({"ProcessInstanceId": pid, "AnomalyType": kind, "Explanation": explanation})

    for pid, events in processes.items():
        before = [event for event in events if event["_time"] <= CUTOFF]
        after = [event for event in events if event["_time"] > CUTOFF]
        if after:
            first = min(event["_time"] for event in after)
            add(pid, "События после среза", f"После среза 2026-07-01 00:00 UTC+03 найдено событий: {len(after)}; первое зарегистрировано {first.isoformat()}. Проверить согласованность временной границы выгрузки.")

        created: dict[str, dict[str, object]] = {}
        completed: dict[str, dict[str, object]] = {}
        route: list[str] = []
        process_finished = False
        for event in before:
            event_type = event.get("EventType", "")
            task_id = (event.get("TaskId") or "").strip()
            if event_type == "task_created":
                if not task_id:
                    raise ValueError(f"task_created without TaskId in process {pid}")
                if task_id in created:
                    raise ValueError(f"TaskId created more than once: {task_id}")
                created[task_id] = event
            elif event_type == "task_completed":
                if not task_id:
                    raise ValueError(f"task_completed without TaskId in process {pid}")
                if task_id in completed:
                    raise ValueError(f"TaskId completed more than once: {task_id}")
                if task_id not in created:
                    raise ValueError(f"Task completed without prior creation: {task_id}")
                if event["_time"] < created[task_id]["_time"]:
                    raise ValueError(f"Task completion precedes creation: {task_id}")
                completed[task_id] = event
                route.append((event.get("ActivityName") or "(название не указано)").strip())
            elif event_type == "process_completed":
                process_finished = True

        # TaskId, rather than ActivityId/name, links the start and completion.
        for task_id, start_event in created.items():
            start = start_event["_time"]
            name = (start_event.get("ActivityName") or "(название не указано)").strip()
            if task_id in completed:
                finish = completed[task_id]["_time"]
                task_durations.append({"pid": pid, "name": name, "working": working_hours(start, finish),
                                       "calendar": (finish - start).total_seconds() / 3600})

        if not process_finished:
            open_tasks = [event for task_id, event in created.items() if task_id not in completed]
            detail = f"На срез процесс не имел события process_completed; незакрытых заданий к срезу: {len(open_tasks)}. Это состояние требует проверки статуса и причины ожидания."
            add(pid, "Незавершённый процесс", detail)
        else:
            completed_routes[pid] = tuple(route)

    # Tukey upper fence is calculated separately for activities with enough observations.
    by_activity: dict[str, list[float]] = defaultdict(list)
    for task in task_durations:
        by_activity[task["name"]].append(task["working"])
    fences: dict[str, tuple[float, float, int]] = {}
    for name, durations in by_activity.items():
        ordered = sorted(durations)
        q1, q3 = percentile(ordered, 0.25), percentile(ordered, 0.75)
        iqr = q3 - q1
        fence = q3 + 1.5 * iqr
        fences[name] = (q1, q3, len(ordered))
        # Too few examples make quartiles unstable; require 20 completed observations.
        if len(ordered) < 20:
            continue
        for task in task_durations:
            if task["name"] == name and task["working"] > fence:
                add(task["pid"], "Длительное задание",
                    f"Этап «{name}» занял {task['working']:.2f} рабочих ч (календарно {task['calendar']:.2f} ч); верхняя граница Тьюки для этапа Q3 + 1,5×IQR = {fence:.2f} рабочих ч (наблюдений: {len(ordered)}). Значение статистически нетипично и требует проверки.")

    route_counts = Counter(completed_routes.values())
    for pid, route in completed_routes.items():
        if route and route_counts[route] == 1:
            add(pid, "Редкий маршрут", f"Маршрут завершённых заданий наблюдался 1 раз из {len(completed_routes)} завершённых процессов: " + " → ".join(route) + ". Уникальность сама по себе не доказывает ошибку; сверить с типом заявки и возвратами.")

    unique_rows = {(row["ProcessInstanceId"], row["AnomalyType"], row["Explanation"]) for row in anomalies}
    if len(unique_rows) != len(anomalies):
        raise ValueError("Duplicate anomaly rows were generated")
    counts.update(row["AnomalyType"] for row in anomalies)
    summary: dict[str, object] = {
        "events": sum(len(events) for events in processes.values()),
        "processes": len(processes),
        "tasks_completed": len(task_durations),
        "completed_processes": len(completed_routes),
        "open_processes": counts["Незавершённый процесс"],
        "route_count": len(route_counts),
        "singleton_routes": sum(1 for count in route_counts.values() if count == 1),
        "anomaly_counts": counts,
        "fences": fences,
    }
    return anomalies, summary


def main() -> int:
    try:
        processes = read_events(INPUT)
        anomalies, summary = analyze(processes)
        with OUTPUT.open("w", encoding="utf-8-sig", newline="") as target:
            writer = csv.DictWriter(target, fieldnames=["ProcessInstanceId", "AnomalyType", "Explanation"])
            writer.writeheader()
            writer.writerows(anomalies)
    except (OSError, ValueError, csv.Error) as error:
        print(f"Ошибка анализа: {error}", file=sys.stderr)
        return 1

    print(f"Обработано событий: {summary['events']}")
    print(f"Заявок: {summary['processes']}; завершено к срезу: {summary['completed_processes']}; незавершено: {summary['open_processes']}")
    print(f"Закрытых заданий с рассчитанной длительностью: {summary['tasks_completed']}")
    print(f"Уникальных маршрутов завершённых процессов: {summary['route_count']}; маршрутов-вариантов с одной заявкой: {summary['singleton_routes']}")
    counts = summary["anomaly_counts"]
    for kind in ("Длительное задание", "Незавершённый процесс", "События после среза", "Редкий маршрут"):
        print(f"{kind}: {counts[kind]}")
    print(f"Всего строк с отклонениями: {len(anomalies)}")
    print(f"Результат сохранён: {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


