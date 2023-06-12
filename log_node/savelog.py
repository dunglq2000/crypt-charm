if __name__ == '__main__':
    import json
    import os
    import datetime
    import uuid

 

    b_log = input()
    now = datetime.datetime.now() 
    log_text = b_log.decode()
    jslog = json.loads(log_text)   
    

    
    msg = f"[NOTIFICATION] Received log from {jslog['id']} at" + str(now) + ":" + f"{jslog['log']}"

    print (msg)
    with open("/home/log_node/LogFile.txt", "a") as file:
        file.write(msg)
        file.write("\n")

    file.close()

    

