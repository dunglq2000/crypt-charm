jsUKc = input("Input: ")

with open("update-key-cloud.json", "w") as f:
    f.write(jsUKc)
    print(jsUKc)

f.close()