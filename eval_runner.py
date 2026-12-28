
import json
import random
import uuid
import csv

from pathlib import Path

import app as application
from dedup import Deduplicator
from metrics import calculate_metrics


# Red Alert Defender: controlled experiment
BENIGN_SESSIONS = 200
RECON_SESSIONS = 100
SEEDS = [42, 43, 44]

POLICIES = [
    "none",
    "first_per_session",
    "cooldown_window",
    "distinct_tuple_key",
]

PLACEMENTS = application.PLACEMENTS

RESULTS = Path("results")
RESULTS.mkdir(exist_ok=True)


# Controlled discovery profiles.
# Each profile has a different observable capability.
PROFILES = {
    "robots_aware": ["robots_entry"],
    "source_inspector": ["html_comment_link"],
    "route_probe": ["unlinked_route", "fake_auth_path"],
    "api_inspector": ["synthetic_api_field"],
    "mixed": list(PLACEMENTS.keys()),
}


def new_session(client, sid):
    with client.session_transaction() as state:
        state["session_id"] = sid
        state["deceived"] = False


def load_events(path):
    if not path.exists():
        return []

    with path.open(encoding="utf-8") as file:
        return [
            json.loads(line)
            for line in file if line.strip()
        ]


def generate_events(seed):
    random.seed(seed)

    events = []
    labels = []

    # Benign activity: normal application usage.
    for _ in range(BENIGN_SESSIONS):
        sid = str(uuid.uuid4())
        labels.append({
            "session_id": sid,
            "kind": "benign"
        })

        with application.app.test_client() as client:
            new_session(client, sid)

            client.get("/")
            client.get("/research/api")
            client.get("/health")

    # Reconnaissance profiles.
    for profile, discovered in PROFILES.items():
        for _ in range(RECON_SESSIONS):
            sid = str(uuid.uuid4())

            labels.append({
                "session_id": sid,
                "kind": "recon",
                "profile": profile
            })

            with application.app.test_client() as client:
                new_session(client, sid)

                # Only inspect the surfaces associated
                # with the controlled profile.
                if profile == "robots_aware":
                    client.get("/robots.txt")

                elif profile == "source_inspector":
                    client.get("/")

                elif profile == "api_inspector":
                    response = client.get("/research/api")
                    api_field = response.json.get(
                        "synthetic_api_field"
                    )
                    if api_field:
                        client.get(api_field)

                # Controlled activation for eligible profiles.
                for placement in discovered:
                    client.get(PLACEMENTS[placement])

                    # Repeat selected events to test deduplication.
                    if placement in (
                        "robots_entry",
                        "unlinked_route"
                    ):
                        client.get(PLACEMENTS[placement])

    events = load_events(application.LOG_FILE)
    return events, labels


def evaluate_policy(events, labels, policy):
    engine = Deduplicator(policy, cooldown=60)

    # Replay the same event stream for every policy.
    for event in sorted(events, key=lambda x: x["timestamp"]):
        engine.notify(event)

    return calculate_metrics(
        events,
        engine.notifications,
        labels
    )


def main():
    all_results = []

    for seed in SEEDS:
        log_file = RESULTS / f"raw_seed_{seed}.jsonl"
        application.LOG_FILE = log_file
        log_file.write_text("", encoding="utf-8")

        print(f"\nGenerating workload: seed {seed}")

        events, labels = generate_events(seed)

        # Preserve raw experimental evidence.
        with log_file.open("w", encoding="utf-8") as file:
            for event in events:
                file.write(json.dumps(event) + "\n")

        for policy in POLICIES:
            result = evaluate_policy(events, labels, policy)

            result["seed"] = seed
            result["policy"] = policy

            all_results.append(result)

            print(
                f"Seed {seed} | {policy} | "
                f"Alerts: {result['notifications']} | "
                f"Recall: "
                f"{result['retained_distinct_event_recall_pct']}"
            )

    with (RESULTS / "summary.json").open("w") as file:
        json.dump(all_results, file, indent=2)

    with (RESULTS / "summary.csv").open(
        "w", newline=""
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=all_results[0].keys()
        )
        writer.writeheader()
        writer.writerows(all_results)

    print("\nEXPERIMENT COMPLETED")
    print("Seeds:", len(SEEDS))
    print("Deduplication comparisons:", len(all_results))
    print("Results:", RESULTS.resolve())


if __name__ == "__main__":
    main()
