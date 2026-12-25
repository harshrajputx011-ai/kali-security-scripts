import psutil
from datetime import datetime

SUSPICIOUS_PATHS = ("/tmp", "/dev/shm", "/var/tmp")

def audit_processes():
    print(f"--- Process & Network Audit [{datetime.now().strftime('%H:%M:%S')}] ---\n")

    for proc in psutil.process_iter(["pid", "name", "username", "exe"]):
        try:
            info = proc.info
            exe_path = info.get("exe") or ""
            connections = proc.net_connections(kind="inet")

            is_temp_exec = exe_path.startswith(SUSPICIOUS_PATHS)
            established = [
                f"{c.laddr.ip}:{c.laddr.port} -> {c.raddr.ip}:{c.raddr.port}"
                for c in connections
                if c.status == "ESTABLISHED" and c.raddr
            ]

            if is_temp_exec or established:
                alert_tag = "[ALERT: TEMP DIR]" if is_temp_exec else "[NET ACTIVE]"
                print(f"{alert_tag} PID: {info['pid']} | User: {info['username']} | Name: {info['name']}")
                if exe_path:
                    print(f"   Binary: {exe_path}")
                for conn in established:
                    print(f"   Connection: {conn}")
                print()

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

if __name__ == "__main__":
    audit_processes()
