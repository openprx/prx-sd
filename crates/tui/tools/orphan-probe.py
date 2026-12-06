#!/usr/bin/env python3
"""Check that `sd tui` ends when its process group is orphaned in the
background of its terminal (plan P002, batch 3b security audit M3).

Under a new pseudo-terminal, the child plays the shell: it leads the session,
starts a wrapper in a process group of its own, gives that group the
foreground, and the wrapper starts `sd tui` in the same group. With two
levels (round 2 of the audit, R2-M1), wrapper 1 starts wrapper 2 and wrapper 2
starts `sd tui`, all in one group, so the TUI's parent stays in its group.
After a delay the shell kills wrapper 1 with SIGKILL and takes the foreground
back, as a shell does when a job dies.

With levels 0 (the control case) nothing is killed: the shell only takes the
foreground back, as `bg` leaves a job. The group is not orphaned, so the TUI
must stop (state T) and stay alive rather than exit. Nothing is typed. `sd tui` is now in an orphaned
background group; it must end within one second, with status 129 if this
probe can see it (it cannot wait for a process it did not start, so only the
time is checked here).

Usage: orphan-probe.py <path to sd> <data dir> [delay seconds] [levels: 0, 1 or 2]
Exit status: 0 if `sd tui` ended within one second, 1 otherwise.
"""

import os
import pty
import select
import signal
import sys
import time


def shell(sd, data_dir, delay, levels, report):
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    shell_pgid = os.getpgrp()
    pid_pipe = os.pipe()
    wrapper = os.fork()
    if wrapper == 0:
        os.setpgid(0, 0)
        os.tcsetpgrp(0, os.getpgrp())
        signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        if levels == 2:
            inner = os.fork()
            if inner != 0:
                # Wrapper 1: waits for wrapper 2.
                os.waitpid(inner, 0)
                os._exit(0)
        tui = os.fork()
        if tui == 0:
            os.execv(sd, [sd, "--data-dir", data_dir, "tui", "--read-only"])
        os.write(pid_pipe[1], f"{tui}\n".encode())
        os.waitpid(tui, 0)
        os._exit(0)
    try:
        # Both sides set the group, so neither depends on who runs first.
        os.setpgid(wrapper, wrapper)
    except OSError:
        pass
    tui = int(os.read(pid_pipe[0], 64).decode().strip())
    time.sleep(delay)
    alive_before = alive(tui)
    # With two levels the TUI's parent (wrapper 2) is in its group.
    parent = os.popen(f"ps -o ppid= -p {tui}").read().strip()
    parent_in_group = bool(parent) and os.getpgid(int(parent)) == os.getpgid(tui)
    if levels == 0:
        os.tcsetpgrp(0, shell_pgid)
        moved_at = time.monotonic()
        stopped_after = None
        while time.monotonic() - moved_at < 2.0:
            state = os.popen(f"ps -o stat= -p {tui}").read().strip()
            if stopped_after is None and state.startswith("T"):
                stopped_after = time.monotonic() - moved_at
            time.sleep(0.02)
        alive_after = alive(tui)
        os.killpg(wrapper, signal.SIGKILL)
        os.waitpid(wrapper, 0)
        with open(report, "w") as out:
            out.write(
                f"levels=0\ntui_pid={tui}\nalive_before_kill={alive_before}\n"
                f"stopped_after_s={stopped_after}\nalive_after_2s={alive_after}\n"
            )
        return
    os.kill(wrapper, signal.SIGKILL)
    os.waitpid(wrapper, 0)
    os.tcsetpgrp(0, shell_pgid)
    killed_at = time.monotonic()
    ended_after = None
    while time.monotonic() - killed_at < 5.0:
        if not alive(tui):
            ended_after = time.monotonic() - killed_at
            break
        time.sleep(0.02)
    if ended_after is None:
        os.kill(tui, signal.SIGKILL)
    with open(report, "w") as out:
        out.write(
            f"levels={levels}\ntui_pid={tui}\ntui_parent_in_group={parent_in_group}\n"
            f"alive_before_kill={alive_before}\nended_after_s={ended_after}\n"
        )


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # A zombie still answers; check the state where `ps` can tell.
    state = os.popen(f"ps -o stat= -p {pid}").read().strip()
    return bool(state) and not state.startswith("Z")


def main():
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    sd = os.path.abspath(sys.argv[1])
    data_dir = os.path.abspath(sys.argv[2])
    delay = float(sys.argv[3]) if len(sys.argv) > 3 else 2.0
    levels = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    if levels not in (0, 1, 2):
        print("levels must be 0, 1 or 2", file=sys.stderr)
        return 2
    report = os.path.join(data_dir + ".orphan-probe")
    child, master = pty.fork()
    if child == 0:
        try:
            shell(sd, data_dir, delay, levels, report)
        finally:
            os._exit(0)
    # Keep the terminal drained so the TUI never blocks on a write.
    while True:
        ready, _, _ = select.select([master], [], [], 0.1)
        if ready:
            try:
                if not os.read(master, 65536):
                    break
            except OSError:
                break
        done, _ = os.waitpid(child, os.WNOHANG)
        if done:
            break
    os.close(master)
    with open(report) as f:
        text = f.read()
    os.unlink(report)
    print(text, end="")
    ended = dict(line.split("=", 1) for line in text.split())
    if levels == 0:
        ok = ended.get("alive_before_kill") == "True" and ended.get("alive_after_2s") == "True"
        ok = ok and ended.get("stopped_after_s") not in (None, "None") and float(ended["stopped_after_s"]) <= 1.0
        print("result=" + ("pass" if ok else "FAIL"))
        return 0 if ok else 1
    ok = ended.get("alive_before_kill") == "True" and ended.get("ended_after_s") not in (None, "None")
    ok = ok and float(ended["ended_after_s"]) <= 1.0
    # The two-level case only tests R2-M1 when the TUI's parent is in its group.
    ok = ok and (levels == 1 or ended.get("tui_parent_in_group") == "True")
    print("result=" + ("pass" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
