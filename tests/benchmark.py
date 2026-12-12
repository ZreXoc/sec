"""Run with python3 tests/benchmark.py. Uses only disposable test data."""

import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from helpers import REPO_ROOT, SEC_BIN

def median_ms(action):
    samples = []
    for _ in range(3):
        start = time.perf_counter()
        action()
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples)


def main():
    sys.path.insert(0, str(REPO_ROOT))
    from sec.runner import build_redactor, stream_redacted

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = {
            "HOME": tmp,
            "PATH": os.environ["PATH"],
            "SEC_FILE": str(root / "store/env.sops.yaml"),
            "SOPS_AGE_KEY_FILE": str(root / "age/keys.txt"),
        }

        def cli(*args, payload=None):
            subprocess.run(
                [str(SEC_BIN), *args], env=env, check=True, input=payload,
                text=True, stdout=subprocess.DEVNULL, timeout=10,
            )

        startup = median_ms(lambda: cli("--version"))
        print(f"CLI startup (--version): {startup:.2f} ms")
        cli("init")
        runs = iter(range(3))

        def import_batch():
            i = next(runs)
            data = "".join(f"KEY_{n}=sample-{i}-{n}\n" for n in range(100))
            cli("import", "default", "-", "--overwrite", payload=data)

        elapsed = median_ms(import_batch)
        print(f"Existing group, 100 assignments: {elapsed:.2f} ms")
        cli("check")
        keys = {f"KEY_{n}": f"sample-token-{n:02d}" for n in range(32)}
        patterns = build_redactor(keys)
        log = root / "log"
        log.write_bytes(b"200 GET /resource token=sample-token-03\n" * 8192)
        with open(os.devnull, "wb") as sink:
            elapsed = median_ms(
                lambda: stream_redacted(log.open("rb"), sink.fileno(), *patterns)
            )
        rate = log.stat().st_size / 2**20 * 1000 / elapsed
        print(f"Redaction, 32 keys: {rate:.2f} MiB/s")


if __name__ == "__main__":
    main()
