import pandas as pd


def detect_threats(logs, threshold=3, window=60):
    logs = logs.copy()
    logs["timestamp"] = pd.to_datetime(logs["timestamp"])
    logs = logs.sort_values("timestamp")

    failed = logs[logs["status"] == "Failed"]
    successful = logs[logs["status"] == "Success"]

    alerts = []
    duration = pd.Timedelta(seconds=window)

    def add_alert(threat, severity, source, details):
        alerts.append({
            "Threat": threat,
            "Severity": severity,
            "Source": source,
            "Details": details
        })

    # Rule 1: Potential brute-force attack
    for (ip, username), group in failed.groupby(
        ["ip_address", "username"]
    ):
        for timestamp in group["timestamp"]:
            recent = group[
                (group["timestamp"] >= timestamp - duration)
                & (group["timestamp"] <= timestamp)
            ]

            if len(recent) >= threshold:
                add_alert(
                    "Potential Brute Force",
                    "High",
                    ip,
                    f"{len(recent)} failed logins targeting {username}"
                )
                break

    # Rule 2: Potential password spraying
    for ip, group in failed.groupby("ip_address"):
        for timestamp in group["timestamp"]:
            recent = group[
                (group["timestamp"] >= timestamp - duration)
                & (group["timestamp"] <= timestamp)
            ]

            users = recent["username"].nunique()

            if users >= threshold:
                add_alert(
                    "Potential Password Spraying",
                    "Medium",
                    ip,
                    f"Targeted {users} different accounts"
                )
                break

    # Rule 3: Success following repeated failures
    for _, login in successful.iterrows():
        previous = failed[
            (failed["ip_address"] == login["ip_address"])
            & (failed["username"] == login["username"])
            & (failed["timestamp"] < login["timestamp"])
            & (failed["timestamp"] >= login["timestamp"] - duration)
        ]

        if len(previous) >= threshold:
            add_alert(
                "Suspicious Successful Login",
                "High",
                login["ip_address"],
                f"Successful login after {len(previous)} failures"
            )

    # Rule 4: Potential distributed brute force
    for username, group in failed.groupby("username"):
        for timestamp in group["timestamp"]:
            recent = group[
                (group["timestamp"] >= timestamp - duration)
                & (group["timestamp"] <= timestamp)
            ]

            unique_ips = recent["ip_address"].nunique()

            if unique_ips >= threshold:
                add_alert(
                    "Potential Distributed Brute Force",
                    "High",
                    username,
                    f"Targeted by {unique_ips} different IPs"
                )
                break

    # Rule 5: Privileged Account Attack

    privileged_users = ["admin", "root"]

    privileged_failed = failed[
        failed["username"].isin(privileged_users)
    ]

    for (ip, username), group in privileged_failed.groupby(
        ["ip_address", "username"]
    ):
        for timestamp in group["timestamp"]:
            recent = group[
                (group["timestamp"] >= timestamp - duration)
                & (group["timestamp"] <= timestamp)
            ]

            if len(recent) >= 3:
                add_alert(
                    "Privileged Account Attack",
                    "Medium",
                    ip,
                    f"{len(recent)} failed logins targeting privileged account {username}"
                )
                break

    return pd.DataFrame(
        alerts,
        columns=["Threat", "Severity", "Source", "Details"]
    )
