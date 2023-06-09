from charm.toolbox.pairinggroup import PairingGroup,ZR,G1,GT,pair
from charm.toolbox.secretutil import SecretUtil
from charm.toolbox.ABEncMultiAuth import ABEncMultiAuth



class MAABE(object):
    def __init__(self, groupObj):
        self.util = SecretUtil(groupObj, verbose=False)  #Create Secret Sharing Scheme
        self.group = groupObj    #:Prime order group
    
    def setup(self):
        '''Global Setup (executed by CA)'''
        #:In global setup, a bilinear group G of prime order p is chosen
        #:The global public parameters, GP and p, and a generator g of G. A random oracle H maps global identities GID to elements of G
    
        #:group contains 
        #:the prime order p is contained somewhere within the group object
        g = self.group.random(G1)
        #: The oracle that maps global identities GID onto elements of G
        #:H = lambda str: g** group.hash(str)
        H = lambda x: self.group.hash(x, G1)
        a = self.group.random()
        b = self.group.random()
        g_a = g ** a
        g_b = g ** b
        GPP = {'g': g, 'g_a': g_a, 'g_b': g_b}
        GMK = {'a': a, 'b': b}
        
        return (GPP, GMK)
    def ctupdate(self, GPP, CT, attribute, UKc):
        '''Updates the cipher-text using the update key, because of the revoked attribute (executed by cloud provider)'''
        CT['C'][attribute] = CT['C'][attribute] * (CT['DS'][attribute] ** UKc[1])
        CT['DS'][attribute] = CT['DS'][attribute] ** UKc[0]
        return CT



def ReceiveCT(): # one CT 
    print("receive CT: ")
    jsonCT = {}
    if os.path.isfile("Ciphertext.json"):
        with open("Ciphertext.json", "r") as f:
            jsonCT = json.load(f)
            #print(jsonCT)
        f.close()
    return jsonCT
            
def Deserialize_CT(ser_CT):
    des_CT = {}
    # deserialize jsonCT:
    tmpC = {}
    tmpCS = {}
    tmpD = {}
    tmpDS = {}
    attribs = list(ser_CT['C'].keys())
    for attrib in attribs:
        tmpC[attrib] = groupObj.deserialize(ser_CT['C'][attrib].encode())
        tmpCS[attrib] = groupObj.deserialize(ser_CT['CS'][attrib].encode())
        tmpD[attrib] = groupObj.deserialize(ser_CT['D'][attrib].encode())
        tmpDS[attrib] = groupObj.deserialize(ser_CT['DS'][attrib].encode())
    des_CT = {
        'C1': groupObj.deserialize(ser_CT['C1'].encode()),
        'C2': groupObj.deserialize(ser_CT['C2'].encode()),
        'C3': groupObj.deserialize(ser_CT['C3'].encode()),
        'C': tmpC,
        'CS': tmpCS,
        'D': tmpD,
        'DS': tmpDS,
        'policy': ser_CT['policy']
    }

    return des_CT
def Serialize_CT(des_CT):
    ser_CT = {}
    tmpC = {}
    tmpCS = {}
    tmpD = {}
    tmpDS = {}
    attribs = list(des_CT['C'].keys())
    for attrib in attribs:
        tmpC[attrib] = groupObj.serialize(des_CT['C'][attrib]).decode()
        tmpCS[attrib] = groupObj.serialize(des_CT['CS'][attrib]).decode()
        tmpD[attrib] = groupObj.serialize(des_CT['D'][attrib]).decode()
        tmpDS[attrib] = groupObj.serialize(des_CT['DS'][attrib]).decode()
    ser_CT = {
        'C1': groupObj.serialize(des_CT['C1']).decode(),
        'C2': groupObj.serialize(des_CT['C2']).decode(),
        'C3': groupObj.serialize(des_CT['C3']).decode(),
        'C': tmpC,
        'CS': tmpCS,
        'D': tmpD,
        'DS': tmpDS,
        'policy': des_CT['policy']
    }

    return ser_CT
if __name__ == '__main__':
    import json
    import os
    import pickle
    import uuid
    groupObj = PairingGroup('SS512')
    maabe = MAABE(groupObj=groupObj)
    print("Hello Im Cloud man")

    authorityAttributes = ['HEAD-DIRECTOR', 'DIVISIONAL MANAGEMENT', 'CEO', 'CTO', 'CIO', 'BRANCH MANANGER', 'ASSISTANT OF BM', 'CUSTOMER SERVICE', 'RELATIONSHIP MANAGEMENT', 'CONSULTANT', 'CENTRAL', 'PROV1', 'PROV2', 'PROV3', 'PROV4', 'PROV5']
    GPP = {}
    UKc = {}
    revoke_attr = "PROV5"
    #CT = None
    List_of_CT = []
    if os.path.isfile("GlobalParams.json"):   # trien khai thi gui gui tu CA qua 
        with open("GlobalParams.json", "r") as f:
            jsGPP = json.load(f)
        f.close()
        GPP = {'g': groupObj.deserialize(jsGPP['g'].encode()),
               'g_a': groupObj.deserialize(jsGPP['g_a'].encode()),
               'g_b': groupObj.deserialize(jsGPP['g_b'].encode())}
        H = lambda x: groupObj.hash(x, G1)
        GPP['H'] = H
        CT= ReceiveCT()
        List_of_CT.append(CT)
        print("CT none: ", CT)
        #update_ct
        #Test first index of List_of_CT index = 0
        index = 0
        if os.path.isfile("UpdateKey_Cloud.json"):
            with open("UpdateKey_Cloud.json","r") as f:
                jsUKc = json.load(f)
            f.close()
            UKc = (groupObj.deserialize(jsUKc['UKc'][0].encode()),groupObj.deserialize(jsUKc['UKc'][1].encode()))
            print("UKc:", UKc)
            revoke_attr = jsUKc['UKc'][2]
            ciphertext = Deserialize_CT(List_of_CT[0])


            ciphertext = maabe.ctupdate( GPP, ciphertext, revoke_attr, UKc)
            print("UCT: ",ciphertext)
            List_of_CT[0] = Serialize_CT(ciphertext)
            print("Serialize CT: ", List_of_CT[0])




    