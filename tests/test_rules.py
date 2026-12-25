"""Check the custom rules against a running lab.

    docker compose exec -T wazuh.manager \\
        /var/ossec/framework/python/bin/python3 - < tests/test_rules.py

Log lines go into the manager's own queue and files are really created, so the
decoders, the rules and the file monitoring are all exercised. Every rule is
tested twice: it must fire on suspicious input and stay quiet on normal input.
"""
import json
import os
import socket
import sys
import time

ALERTS = "/var/ossec/logs/alerts/alerts.json"
QUEUE = "/var/ossec/queue/sockets/queue"
RUN = str(int(time.time()))


def send(kind, location, message):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.connect(QUEUE)
        s.send(f"{kind}:{location}:{message}".encode())


def ssh(ip, times, user="invalid user guest"):
    for i in range(times):
        stamp = time.strftime("%b %d %H:%M:%S")
        send("1", "/var/log/auth.log",
             f"{stamp} lab sshd[{4000 + i}]: Failed password for {user} from {ip} port {50000 + i} ssh2")


def powershell(host, script):
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           "<Provider Name='Microsoft-Windows-PowerShell'/><EventID>4104</EventID><Level>3</Level>"
           "<Channel>Microsoft-Windows-PowerShell/Operational</Channel>"
           f"<Computer>{host}</Computer></System><EventData>"
           "<Data Name='MessageNumber'>1</Data><Data Name='MessageTotal'>1</Data>"
           f"<Data Name='ScriptBlockText'>{script}</Data>"
           "<Data Name='ScriptBlockId'>00000000-0000-0000-0000-000000000001</Data></EventData></Event>")
    send("f", "EventChannel", json.dumps({"Message": "Creating Scriptblock text", "Event": xml}))


def suricata(ip, signature):
    send("1", "/var/log/suricata/eve.json", json.dumps({
        "timestamp": "2026-01-01T00:00:00.000000+0000", "event_type": "alert",
        "src_ip": ip, "dest_ip": "10.0.0.10", "proto": "TCP",
        "alert": {"signature": signature, "severity": 2}}))


def create(path):
    with open(path, "w") as f:
        f.write("harmless test file\n")


def alerts_since(start):
    with open(ALERTS, encoding="utf-8", errors="replace") as f:
        f.seek(start)
        for line in f:
            try:
                yield json.loads(line)["rule"]
            except (ValueError, KeyError):
                continue


def main():
    start = os.path.getsize(ALERTS)
    in_etc = f"/etc/lab-{RUN}.conf"
    text = f"/var/www/html/uploads/lab-{RUN}.txt"
    script = f"/var/www/html/uploads/lab-{RUN}.php"

    ssh("203.0.113.10", 5)
    ssh("203.0.113.11", 5, user="root")
    ssh("203.0.113.12", 4)
    for last in range(20, 25):
        ssh(f"203.0.113.{last}", 1)
    powershell("PC-ONE", "[Convert]::FromBase64String('aGVsbG8=')")
    powershell("PC-TWO", "Get-ChildItem C:\\Reports")
    suricata("10.0.0.5", "ET SCAN NMAP -sS window 1024")
    suricata("10.0.0.6", "ET INFO Observed DNS Query")
    for path in (in_etc, text, script):
        create(path)

    # rule, text to look for in its alert, should it fire, label
    cases = [
        ("100100", "203.0.113.10", True, "5 failures, invalid user"),
        ("100105", "203.0.113.11", True, "5 failures, existing user"),
        ("100100", "203.0.113.12", False, "4 failures only"),
        ("100100", "203.0.113.2", False, "5 failures from 5 addresses"),
        ("100105", "203.0.113.10", False, "unknown user is left to 100100"),
        ("100101", "PC-ONE", True, "script decodes Base64"),
        ("100101", "PC-TWO", False, "script lists a folder"),
        ("100102", "10.0.0.5", True, "Nmap scan signature"),
        ("100102", "10.0.0.6", False, "ordinary DNS signature"),
        ("100103", in_etc, True, "new file in /etc"),
        ("100103", text, False, "new file elsewhere"),
        ("100104", script, True, "script in uploads"),
        ("100104", text, False, "text file in uploads"),
    ]

    def fired(rule, needle):
        return any(r["id"] == rule and needle in r["description"] for r in alerts_since(start))

    deadline = time.time() + 40
    while time.time() < deadline and not all(fired(r, n) for r, n, want, _ in cases if want):
        time.sleep(1)
    time.sleep(3)

    failed = 0
    for rule, needle, want, label in cases:
        ok = fired(rule, needle) == want
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {rule}  {'fires' if want else 'quiet'}  {label}")
    print(f"{len(cases) - failed} of {len(cases)} checks passed")
    if failed:
        for r in alerts_since(start):
            print("  seen:", r["id"], r["description"][:110])
    for path in (in_etc, text, script):
        os.remove(path)
    return 1 if failed else 0


sys.exit(main())
