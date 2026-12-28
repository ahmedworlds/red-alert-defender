
def calculate_metrics(events, notifications, labels):
    """
    labels:
      [{"session_id": "...", "kind": "benign"}]
      [{"session_id": "...", "kind": "recon"}]

    events: all raw JSONL events
    notifications: events retained by deduplication
    """

    benign = {
        x["session_id"]
        for x in labels
        if x["kind"] == "benign"
    }

    recon = {
        x["session_id"]
        for x in labels
        if x["kind"] == "recon"
    }

    hit_sessions = {
        x["session_id"]
        for x in events
    }

    # RQ1: Detection capture rate
    captured = len(recon & hit_sessions)

    capture_rate = (
        captured / len(recon) * 100
        if recon else None
    )

    # RQ2: False activations per 1,000 legitimate sessions
    false_positives = len(benign & hit_sessions)

    false_positive_rate = (
        false_positives / len(benign) * 1000
        if benign else None
    )

    # RQ3: Alert reduction
    raw_count = len(events)
    alert_count = len(notifications)

    alert_reduction = (
        (1 - alert_count / raw_count) * 100
        if raw_count else None
    )

    # Distinct-event retention
    def event_key(event):
        return (
            event["session_id"],
            event["placement"],
            event["event_type"],
        )

    distinct_events = {
        event_key(x) for x in events
    }

    retained_events = {
        event_key(x) for x in notifications
    }

    retained_recall = (
        len(distinct_events & retained_events)
        / len(distinct_events) * 100
        if distinct_events else None
    )

    return {
        "recon_sessions": len(recon),
        "legitimate_sessions": len(benign),
        "raw_events": raw_count,
        "notifications": alert_count,
        "captured_sessions": captured,
        "false_positive_sessions": false_positives,
        "detection_capture_rate_pct": capture_rate,
        "false_positives_per_1000": false_positive_rate,
        "alert_reduction_pct": alert_reduction,
        "retained_distinct_event_recall_pct": retained_recall,
    }
