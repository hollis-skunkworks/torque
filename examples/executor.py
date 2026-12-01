#!/usr/bin/env python3
"""Exercise the Torque executor protocol against a throwaway instance."""
import argparse
import json
from urllib.request import Request, urlopen


def call(base, method, path, body=None):
    payload = None if body is None else json.dumps(body).encode()
    request = Request(
        base.rstrip("/") + path,
        data=payload,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url")
    args = parser.parse_args()
    path = "/api/v1/tasks"
    task = call(args.base_url, "POST", path, {
        "title": "Demo task",
        "done_when": [{"id": "demo", "text": "Compute the expected answer"}],
    })
    path += "/" + task["id"]
    lease = call(args.base_url, "POST", path + "/claim", {"executor": "demo-worker"})
    print("Prior activity:", lease["entries"])
    credentials = {"executor": "demo-worker", "claim_token": lease["claim_token"]}
    call(args.base_url, "POST", path + "/heartbeat", credentials)
    call(args.base_url, "POST", path + "/progress", {**credentials, "message": "Started demo"})
    answer = sum([30, 12])
    call(args.base_url, "POST", path + "/result", {
        **credentials, "message": f"Computed answer: {answer}",
        "results": {"demo": "pass" if answer == 42 else "fail"},
    })
    reviewed = call(args.base_url, "POST", path + "/review", {
        "executor": "demo-reviewer",
        "status": "done" if answer == 42 else "needs_changes",
    })
    print(reviewed["id"], reviewed["status"])


if __name__ == "__main__":
    main()
