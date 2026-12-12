import subprocess
import time
from datetime import datetime
from pathlib import Path

BASE = Path.home() / "chatgpt-security-lab" / "red-owl"
LOG = BASE / "logs" / "monitor.log"

INTERVAL = 3
CPU_ALERT = 80.0
MEM_ALERT = 20.0

def get_processes():
    result = subprocess.run(
        ["ps", "-eo", "pid,ppid,%cpu,%mem,comm", "--sort=-%cpu"],
        capture_output=True,
        text=True,
        check=True
    )

    processes = []
    for line in result.stdout.splitlines()[1:11]:
        parts = line.split(None, 4)
        if len(parts) == 5:
            pid, ppid, cpu, mem, name = parts
            processes.append(
                (int(pid), int(ppid), float(cpu), float(mem), name)
            )
    return processes

print("\n🦉 RED OWL — LIVE PROCESS MONITOR")
print("Monitoring Penguin Linux only.")
print("Read-only mode. Press CTRL+C to stop.\n")

try:
    while True:
        now = datetime.now().astimezone().isoformat(timespec="seconds")
        processes = get_processes()

        print(f"\n===== {now} =====")
        print(f"{'PID':>7} {'CPU%':>7} {'MEM%':>7} PROCESS")
        print("-" * 42)

        records = []
        for pid, ppid, cpu, mem, name in processes:
            print(f"{pid:>7} {cpu:>7.1f} {mem:>7.1f} {name}")

            status = "REVIEW" if cpu >= CPU_ALERT or mem >= MEM_ALERT else "NORMAL"
            records.append(
                f"{now} | {status} | PID={pid} | CPU={cpu:.1f}% "
                f"| MEM={mem:.1f}% | PROCESS={name}"
            )

            if status == "REVIEW":
                print(f"  [!] REVIEW: {name} (PID {pid})")

        with LOG.open("a") as file:
            file.write("\n".join(records) + "\n")

        # Keep the log bounded to approximately 1 MB.
        if LOG.stat().st_size > 1_000_000:
            lines = LOG.read_text().splitlines()
            LOG.write_text("\n".join(lines[-3000:]) + "\n")

        time.sleep(INTERVAL)

except KeyboardInterrupt:
    print("\n\n🦉 Red Owl monitor stopped safely.")
    print(f"Log saved at: {LOG}")

except Exception as error:
    print(f"\nMonitor error: {error}")
