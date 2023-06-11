import os
import subprocess
import signal


processes = []

processes.append(subprocess.Popen([
    "socat",
    "TCP-LISTEN:1339,reuseaddr,fork",
    "EXEC:\"/.save_log.sh\""
]))



def terminate_processes():
    for process in processes:
        process.terminate()


signal.signal(signal.SIGTERM, terminate_processes)

for process in processes:
    process.wait()