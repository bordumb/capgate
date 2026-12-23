#!/usr/bin/env python3
"""Linux kernel `dm-flakey` (`drop_writes`) ext4 power-cut / unsynced-write-discard harness.

Provides a disposable ext4 filesystem mounted over a Linux device-mapper `flakey` target backed by
a sparse loop image. Sending `SIGKILL` to target processes (and waiting for kernel task exit so no
post-cut user-space instruction can observe a fake `BLK_STS_OK` `fsync` completion under
`drop_writes`), then immediately switching the live device-mapper table to `0 180 1 drop_writes`
with `dmsetup suspend --nolockfs` + `dmsetup resume` before `umount` discards every dirty kernel
page-cache buffer that was not flushed via `fsync`/`fdatasync` prior to the power-cut instant —
matching physical power loss at the block layer.

Includes an executable negative control (`verify_unsynced_discard_negative_control`) proving that
an `fsync`ed file survives while an adjacent un-`fsync`ed file is discarded on remount.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


def dm_flakey_available() -> tuple[bool, str]:
    """Return `(available, reason)` for passwordless `sudo` + `losetup` + `dmsetup` + `dm_flakey`."""
    if not sys.platform.startswith("linux"):
        return False, "requires Linux kernel device-mapper (dm-flakey)"
    for tool in ("sudo", "losetup", "dmsetup", "mkfs.ext4", "mount", "umount"):
        if shutil.which(tool) is None:
            return False, f"missing required tool: {tool}"
    probe = subprocess.run(
        ["sudo", "-n", "modprobe", "dm_flakey"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        return False, f"sudo modprobe dm_flakey failed: {probe.stderr.strip()}"
    return True, "ok"


def _sudo(args: list[str], *, input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["sudo", "-n", *args],
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"sudo {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc


class DmFlakeyExt4Disk:
    """Context manager owning one sparse backing file, loop device, `dm-flakey` target, and ext4 mount."""

    def __init__(self, size_mib: int = 256) -> None:
        self.size_mib = size_mib
        self.work_dir: Path | None = None
        self.img_path: Path | None = None
        self.mnt_dir: Path | None = None
        self.loop_dev: str | None = None
        self.dm_name = f"cg_flakey_{os.getpid()}_{int(time.monotonic() * 1000) % 1_000_000}"
        self.dm_dev = f"/dev/mapper/{self.dm_name}"
        self.sectors = (size_mib * 1024 * 1024) // 512
        self.mounted = False
        self.dm_created = False

    def _normal_table(self) -> str:
        assert self.loop_dev is not None
        return f"0 {self.sectors} flakey {self.loop_dev} 0 3600 0\n"

    def _drop_writes_table(self) -> str:
        assert self.loop_dev is not None
        return f"0 {self.sectors} flakey {self.loop_dev} 0 0 180 1 drop_writes\n"

    def __enter__(self) -> "DmFlakeyExt4Disk":
        self.work_dir = Path(tempfile.mkdtemp(prefix="cg-dmflakey-"))
        self.img_path = self.work_dir / "disk.img"
        self.mnt_dir = self.work_dir / "mnt"
        self.mnt_dir.mkdir(mode=0o700)
        with open(self.img_path, "wb") as fh:
            fh.truncate(self.size_mib * 1024 * 1024)
        lo = _sudo(["losetup", "--find", "--show", str(self.img_path)])
        self.loop_dev = lo.stdout.strip()
        _sudo(["dmsetup", "create", self.dm_name], input_text=self._normal_table())
        self.dm_created = True
        _sudo(["mkfs.ext4", "-F", "-q", "-m", "0", self.dm_dev])
        self.mount_rw()
        return self

    def mount_rw(self) -> Path:
        assert self.mnt_dir is not None
        _sudo(["mount", "-t", "ext4", "-o", "rw,commit=600", self.dm_dev, str(self.mnt_dir)])
        self.mounted = True
        uid, gid = os.geteuid(), os.getegid()
        _sudo(["chown", f"{uid}:{gid}", str(self.mnt_dir)])
        return self.mnt_dir

    def cut_power_and_remount(self, pids_to_kill: list[int] | None = None) -> Path:
        """Kill target processes first so no post-cut user-space instruction can observe a fake
        `BLK_STS_OK` `fsync` completion under `drop_writes`, then immediately switch `dm-flakey`
        to `drop_writes` (`--nolockfs`) before `umount` to discard all un-`fsync`ed page cache."""
        assert self.mnt_dir is not None
        kill_set: set[int] = set(pids_to_kill or [])
        for pid in list(kill_set):
            for child_file in Path(f"/proc/{pid}/task").glob("*/children"):
                try:
                    for tok in child_file.read_text(encoding="utf-8").split():
                        kill_set.add(int(tok))
                except (OSError, ValueError):
                    pass

        for pid in kill_set:
            try:
                os.kill(pid, 9)
            except OSError:
                pass

        deadline = time.monotonic() + 3.0
        for pid in kill_set:
            stat_path = Path(f"/proc/{pid}/stat")
            while time.monotonic() < deadline:
                try:
                    raw_stat = stat_path.read_text(encoding="utf-8")
                except OSError:
                    break
                after_comm = raw_stat.rsplit(") ", 1)
                if len(after_comm) == 2 and after_comm[1][:1] in ("Z", "X", "x"):
                    break
                time.sleep(0.002)

        # Switch block device to drop_writes WITHOUT flushing filesystem (`--nolockfs`)!
        _sudo(["dmsetup", "load", self.dm_name], input_text=self._drop_writes_table())
        _sudo(["dmsetup", "suspend", "--nolockfs", self.dm_name])
        _sudo(["dmsetup", "resume", self.dm_name])

        for attempt in range(20):
            um = _sudo(["umount", "-f", str(self.mnt_dir)], check=False)
            if um.returncode == 0:
                self.mounted = False
                break
            if attempt >= 10:
                um_lazy = _sudo(["umount", "-lf", str(self.mnt_dir)], check=False)
                if um_lazy.returncode == 0:
                    self.mounted = False
                    break
            time.sleep(0.03)
        if self.mounted:
            raise RuntimeError(f"failed to unmount dm-flakey mount {self.mnt_dir}")

        # Restore working block table and run ext4 journal recovery via mount.
        _sudo(["dmsetup", "load", self.dm_name], input_text=self._normal_table())
        _sudo(["dmsetup", "suspend", self.dm_name])
        _sudo(["dmsetup", "resume", self.dm_name])
        _sudo(["fsck.ext4", "-p", self.dm_dev], check=False)
        return self.mount_rw()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self.mounted and self.mnt_dir is not None:
            _sudo(["umount", "-lf", str(self.mnt_dir)], check=False)
            self.mounted = False
        if self.dm_created:
            for _ in range(10):
                rm = _sudo(["dmsetup", "remove", "--retry", self.dm_name], check=False)
                if rm.returncode == 0:
                    self.dm_created = False
                    break
                time.sleep(0.05)
        if self.loop_dev is not None:
            _sudo(["losetup", "-d", self.loop_dev], check=False)
            self.loop_dev = None
        if self.work_dir is not None:
            shutil.rmtree(self.work_dir, ignore_errors=True)


def verify_unsynced_discard_negative_control(disk: DmFlakeyExt4Disk) -> dict[str, Any]:
    """Prove `cut_power_and_remount` preserves `fsync`ed bytes and discards un-`fsync`ed dirty pages."""
    assert disk.mnt_dir is not None
    nc_dir = disk.mnt_dir / "nc_power_cut"
    nc_dir.mkdir(exist_ok=True)
    synced = nc_dir / "synced.bin"
    unsynced = nc_dir / "unsynced.bin"

    with open(synced, "wb") as f_sync:
        f_sync.write(b"DURABLE_FSYNC_OK\n" * 256)
        f_sync.flush()
        os.fsync(f_sync.fileno())
    dir_fd = os.open(str(nc_dir), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)

    # Write dirty page-cache data WITHOUT fsync, then immediately yank block-device power!
    with open(unsynced, "wb") as f_dirty:
        f_dirty.write(b"DIRTY_UNSYNCED_PAGE_CACHE\n" * 1024)
        f_dirty.flush()

    disk.cut_power_and_remount()

    synced_ok = synced.is_file() and synced.read_bytes().startswith(b"DURABLE_FSYNC_OK\n")
    unsynced_bytes = unsynced.read_bytes() if unsynced.exists() else b""
    unsynced_discarded = b"DIRTY_UNSYNCED_PAGE_CACHE" not in unsynced_bytes
    shutil.rmtree(nc_dir, ignore_errors=True)
    return {
        "name": "dm_flakey_unsynced_page_cache_discard_verified",
        "caught": bool(synced_ok and unsynced_discarded),
        "synced_preserved": synced_ok,
        "unsynced_discarded": unsynced_discarded,
    }
