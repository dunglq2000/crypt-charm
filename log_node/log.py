if __name__ == '__main__':
    import json
    import os
    import datetime
    import sys
    now = datetime.datetime.now()
    
    log_txt = "{\"id\": 123, \"log\":\"something\"}" # cai nay nhan tu client 

    log = json.loads(log_txt)
    msg = f"[NOTIFICATION] Received log from {log['id']} at" + str(now) + ":" + f"{log['log']}"

    #print (msg)
    with open("LogFile.txt", "a") as file:
        file.write(msg)
        file.write("\n")
   

    file.close()
'''
    filename = sys.argv[1]
    log_txt = ""
    with open(filename,"r") as file:
        log_txt = file.read()
'''   
    

