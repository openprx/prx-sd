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

With levels 1 and 2, nothing is typed. `sd tui` is now in an orphaned
background group; it must end within one second, with status 129 if this
probe can see it (it cannot wait for a process it did not start, so only the
time is checked here).

With levels 0 (the control case) nothing is killed: the shell only takes the
foreground back. The group is not orphaned, so the TUI must stop rather than
exit. The wrapper ignores SIGTTIN and SIGTTOU itself (the TUI keeps the
default actions) and reaps the TUI with WUNTRACED, so the probe records the
signal of every stop and any exit (batch 3b audit R3-F2). The TUI must stop
with SIGTTIN, its own raise, within one second: a stop with SIGTTOU is the
kernel stopping a TUI that has wrongly decided it is orphaned and restores
the terminal on its way out. The shell then continues it in the background
three times, as `bg` does, each time after more than a tick (audit R3-F1),
and it must stop with SIGTTIN again each time. Last the shell gives the
foreground back and continues it, as `fg` does, and one second later the
TUI must be running and must not have exited.

Usage: orphan-probe.py <path to sd> <data dir> [delay seconds] [levels: 0, 1 or 2]
Exit status: 0 if the check of the level passed, 1 otherwise.
"""

import os
import pty
import select
import signal
import sys
import time


BG_ROUNDS = 3


def watch(tui, events):
    """Wrapper of the level-0 case: reap the TUI and report every stop and
    the end, one line each, on `events`."""
    # After the fork: the TUI keeps the default actions.
    signal.signal(signal.SIGTTIN, signal.SIG_IGN)
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    while True:
        _, status = os.waitpid(tui, os.WUNTRACED)
        if os.WIFSTOPPED(status):
            os.write(events, f"stop:{signal.Signals(os.WSTOPSIG(status)).name}\n".encode())
            continue
        if os.WIFEXITED(status):
            os.write(events, f"exit:{os.WEXITSTATUS(status)}\n".encode())
        else:
            os.write(events, f"signal:{os.WTERMSIG(status)}\n".encode())
        return


class Events:
    """Lines from the wrapper's event pipe."""

    def __init__(self, fd):
        self.fd = fd
        self.buf = b""
        self.seen = []

    def next(self, timeout):
        deadline = time.monotonic() + timeout
        while b"\n" not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            ready, _, _ = select.select([self.fd], [], [], left)
            if ready:
                chunk = os.read(self.fd, 4096)
                if not chunk:
                    return None
                self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        event = line.decode()
        self.seen.append(event)
        return event


def control(tui, wrapper, shell_pgid, events, alive_before, report):
    """The level-0 case, after the delay: take the foreground, then `bg`
    three times, then `fg`."""
    os.tcsetpgrp(0, shell_pgid)
    moved_at = time.monotonic()
    first = events.next(1.0)
    stopped_after = time.monotonic() - moved_at if first else None
    for _ in range(BG_ROUNDS):
        if first is None or not events.seen[-1].startswith("stop:"):
            break
        time.sleep(0.5)
        quietly(os.kill, tui, signal.SIGCONT)
        if events.next(1.5) is None:
            break
    # `fg`: the foreground back, then SIGCONT to the job. Either fails
    # when the job has already ended, which the events then show.
    quietly(os.tcsetpgrp, 0, wrapper)
    quietly(os.killpg, wrapper, signal.SIGCONT)
    time.sleep(1.0)
    while events.next(0.0) is not None:
        pass
    state = os.popen(f"ps -o stat= -p {tui}").read().strip()
    running_after_fg = alive(tui) and not state.startswith("T")
    os.tcsetpgrp(0, shell_pgid)
    quietly(os.killpg, wrapper, signal.SIGKILL)
    os.waitpid(wrapper, 0)
    stops = [e.split(":", 1)[1] for e in events.seen if e.startswith("stop:")]
    ends = [e for e in events.seen if not e.startswith("stop:")]
    with open(report, "w") as out:
        out.write(
            f"levels=0\ntui_pid={tui}\nalive_before_kill={alive_before}\n"
            f"stopped_after_s={stopped_after}\nstop_signals={','.join(stops) or None}\n"
            f"ended={','.join(ends) or None}\nrunning_1s_after_fg={running_after_fg}\n"
        )


def quietly(call, *args):
    """`call(*args)`, ignoring a process or group that no longer exists."""
    try:
        call(*args)
    except (ProcessLookupError, PermissionError):
        pass


def shell(sd, data_dir, delay, levels, report):
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    shell_pgid = os.getpgrp()
    pid_pipe = os.pipe()
    event_pipe = os.pipe()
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
            signal.signal(signal.SIGTTIN, signal.SIG_DFL)
            signal.signal(signal.SIGTTOU, signal.SIG_DFL)
            os.execv(sd, [sd, "--data-dir", data_dir, "tui", "--read-only"])
        os.write(pid_pipe[1], f"{tui}\n".encode())
        if levels == 0:
            watch(tui, event_pipe[1])
        else:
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
        control(tui, wrapper, shell_pgid, Events(event_pipe[0]), alive_before, report)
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
        ok = ended.get("alive_before_kill") == "True" and ended.get("running_1s_after_fg") == "True"
        ok = ok and ended.get("stopped_after_s") not in (None, "None") and float(ended["stopped_after_s"]) <= 1.0
        # Its own raise every time, once at first and once after each `bg`;
        # never the kernel's SIGTTOU of a restore, never an exit.
        ok = ok and ended.get("stop_signals") == ",".join(["SIGTTIN"] * (1 + BG_ROUNDS))
        ok = ok and ended.get("ended") == "None"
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
