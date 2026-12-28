
class Deduplicator:
    POLICIES = {
        "none",
        "first_per_session",
        "cooldown_window",
        "distinct_tuple_key",
    }

    def __init__(self, policy="none", cooldown=60):
        if policy not in self.POLICIES:
            raise ValueError(f"Invalid policy: {policy}")

        self.policy = policy
        self.cooldown = cooldown
        self.seen = set()
        self.last_seen = {}
        self.notifications = []

    @staticmethod
    def event_key(event):
        return (
            event["session_id"],
            event["placement"],
            event["event_type"],
        )

    def notify(self, event):
        session = event["session_id"]
        key = self.event_key(event)
        timestamp = event["timestamp"]

        if self.policy == "none":
            allowed = True

        elif self.policy == "first_per_session":
            allowed = session not in self.seen
            self.seen.add(session)

        elif self.policy == "distinct_tuple_key":
            allowed = key not in self.seen
            self.seen.add(key)

        else:
            cooldown_key = key
            previous = self.last_seen.get(cooldown_key)

            allowed = (
                previous is None
                or timestamp - previous >= self.cooldown
            )

            if allowed:
                self.last_seen[cooldown_key] = timestamp

        if allowed:
            notification = dict(event)
            self.notifications.append(notification)
            # Notification retained silently for evaluation.
            # print("[SIMULATED ALERT]", key)

        return allowed
