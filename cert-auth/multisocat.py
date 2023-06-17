import os
import subprocess
import signal


processes = []

processes.append(subprocess.Popen([
    "socat",
    #"TCP-LISTEN:1337,reuseaddr,fork",
    "OPENSSL-LISTEN:1337,reuseaddr,fork,cert=ca.pem,verify=0",
    "EXEC:\"python3 /home/cert-auth/register_aa.py\",stderr"
]))


processes.append(subprocess.Popen([
    "socat",
    #"TCP-LISTEN:1338,reuseaddr,fork",
    "OPENSSL-LISTEN:1338,reuseaddr,fork,cert=ca.pem,verify=0",
    "EXEC:\"python3 /home/cert-auth/register_user.py\",stderr"
    ],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE
))


def terminate_processes():
    for process in processes:
        process.terminate()


signal.signal(signal.SIGTERM, terminate_processes)

for process in processes:
    process.wait()