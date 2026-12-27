# Preparing a Zero-Network QEMU/KVM Guest Image for triagetool

`triagetool`'s QEMU/KVM backend **never** modifies your base `.qcow2` image:
- Every detonation creates an ephemeral copy-on-write overlay (`qemu-img create -b base.qcow2`).
- Networking is hard-disabled (`-nic none`).
- The sample is attached on a read-only virtual FAT drive (`fat:ro:...`) containing `sample/<filename>` and `run.bat` / `run.sh`.
- Output is streamed to the host via the VM's serial port (`-serial file:...`) and/or QEMU Guest Agent (`virtio-serial`).

## Optional Guest Autorun Setup (for unattended telemetry)

### Windows Guest (`qemu_windows_image`)
1. Install Windows in a `.qcow2` disk (or use a Microsoft Edge/Win11 evaluation `.qcow2`).
2. Inside the VM, add a Startup Scheduled Task (Run at boot) that checks drives `D:`–`G:` for `triagetool_autorun.bat`, executes it, and redirects stdout/stderr to `COM1:` (the serial port captured by `triagetool`):
   ```bat
   for %%d in (D E F G) do if exist %%d:\triagetool_autorun.bat (
       cmd /c %%d:\triagetool_autorun.bat > COM1: 2>&1
       shutdown /s /t 2
   )
   ```
3. Shut down cleanly and point **Settings → QEMU Windows VM Image** (or `QEMU_WINDOWS_IMAGE`) to that `.qcow2`.

### Linux Guest (`qemu_linux_image`)
1. Add a one-shot systemd unit (or `/etc/rc.local`) that mounts the read-only FAT volume (`LABEL=TRIAGESB` or `/dev/sdb1`), runs `triagetool_autorun.sh` under `strace`, logs to `/dev/ttyS0`, and powers off:
   ```sh
   mkdir -p /mnt/sb && mount -o ro /dev/sdb1 /mnt/sb 2>/dev/null || mount -o ro /dev/vdb1 /mnt/sb 2>/dev/null
   if [ -f /mnt/sb/triagetool_autorun.sh ]; then
       sh /mnt/sb/triagetool_autorun.sh > /dev/ttyS0 2>&1
       poweroff -f
   fi
   ```
2. Shut down cleanly and point **Settings → QEMU Linux VM Image** (or `QEMU_LINUX_IMAGE`) to that `.qcow2`.
