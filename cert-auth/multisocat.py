import os
import subprocess
import signal


processes = []

processes.append(subprocess.Popen([
    "socat",
    "TCP-LISTEN:1337,reuseaddr,fork",
    "EXEC:\"./sign_server.sh\""
]))

processes.append(subprocess.Popen([
    "socat",
    "TCP-LISTEN:1338,reuseaddr,fork",
    "EXEC:\"./sign_user.sh\""
]))


def terminate_processes():
    for process in processes:
        process.terminate()


signal.signal(signal.SIGTERM, terminate_processes)

for process in processes:
    process.wait()