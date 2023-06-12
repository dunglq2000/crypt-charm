import os
import subprocess
import signal


processes = []

processes.append(subprocess.Popen([
    "socat",
    "TCP-LISTEN:1339,reuseaddr,fork",
    "EXEC:\"python3 /home/attr-auth/receive_user_abekey.py\",stderr"
]))


processes.append(subprocess.Popen([
    "socat",
    "TCP-LISTEN:2000,reuseaddr,fork",
    "EXEC:\"python3 /home/attr-auth/distribute_abekey.py\",stderr"
    ],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE
))


def terminate_processes():
    for process in processes:
        process.terminate()


signal.signal(signal.SIGTERM, terminate_processes)

for process in processes:
    process.wait()