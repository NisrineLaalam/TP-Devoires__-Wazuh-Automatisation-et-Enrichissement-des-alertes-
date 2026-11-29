from collections import defaultdict
from datetime import datetime


def group_by_ip_and_period(events, window_minutes=60):
    groups = defaultdict(list)

    for ev in events:
        src_ip = ev.get("src_ip")
        ts = datetime.fromisoformat(ev["timestamp"])

        if not src_ip:            # ila ma kayn ta src_ip
            continue

        bucket = ts.replace(minute= ts.minute // window_minutes * window_minutes, second=0, microsecond=0)
        key = (src_ip, bucket.isoformat())
        groups[key].append(ev)

    summary = []
    for (ip, period), items in groups.items():
        summary.append({
            "src_ip": ip,
            "period": period,
            "count": len(items),
            "max_severity": max(i["severity"] for i in items),
        })
    return summary


if __name__ == "__main__":
    test = [
        {"src_ip": "1.1.1.1", "timestamp": "2026-11-24T09:10:00+00:00", "severity": 5},
        {"src_ip": "1.1.1.1", "timestamp": "2026-11-24T09:40:00+00:00", "severity": 7},
        {"src_ip": "2.2.2.2", "timestamp": "2026-11-24T09:15:00+00:00", "severity": 3},
        {"timestamp": "2026-11-24T09:15:00+00:00", "severity": 3},
    ]
    for row in group_by_ip_and_period(test):
        print(row)