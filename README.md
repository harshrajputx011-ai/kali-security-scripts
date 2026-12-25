# Kali Security Scripts

A collection of defensive Python security automation and detection tools built on Kali Linux.

## Tools Included

1. **`proc_monitor.py`** — Audits running Linux processes, flags executions from temporary directories (`/tmp`, `/dev/shm`), and lists active network connections.
   ```bash
   sudo python3 proc_monitor.py
   ```

2. **`yara_scanner.py` & `suspicious_script.yar`** — Scans directories against custom YARA rules to detect encoded shell execution patterns.
   ```bash
   python3 yara_scanner.py -r suspicious_script.yar -d /path/to/scan
   ```
