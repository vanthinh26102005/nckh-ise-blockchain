#!/usr/bin/env python3
"""Guard the pinned SP1 CUDA client against killing slow-starting servers."""
import re
from pathlib import Path


CLIENT = Path(__file__).parents[1] / "crates/sp1-e2e/vendor/sp1-cuda/src/client.rs"
# Job 6530 observed 2.207 s; keep a bounded margin for cold-start variance.
MIN_STARTUP_WAIT_SECONDS = 5.0


def test_startup_retry_budget_covers_observed_bind_delay():
    source = CLIENT.read_text()
    match = re.search(r"STARTUP_RETRY_ATTEMPTS:\s*usize\s*=\s*(\d+)", source)
    assert match, "CUDA client must expose a named startup retry budget"
    attempts = int(match.group(1))
    interval = 0.1
    assert attempts * interval >= MIN_STARTUP_WAIT_SECONDS


if __name__ == "__main__":
    test_startup_retry_budget_covers_observed_bind_delay()
    print("cuda_startup_guard=PASS")
