"""Background worker: runs scheduled collectors and pipeline stages.

Day 2 replaces this placeholder with Redis Streams consumers and APScheduler jobs.
"""
import time


def main() -> None:
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
