#import pymssql
#import pyodbc
from pwn import remote, context
import os
import json
import base64


'''
Kan Yang, Xiaohua Jia 
 
| From: Expressive, Efficient, and Revocable Data Access Control for Multi-Authority Cloud Storage 
| Published in: Parallel and Distributed Systems, IEEE Transactions on  (Volume: 25,  Issue: 7) 
| Available From: http://ieeexplore.ieee.org/xpl/articleDetails.jsp?arnumber=6620875
| Notes: 

* type:      ciphertext-policy attribute-based encryption (public key)
* setting:   Pairing

:Authors:	artjomb
:Date:		07/2014
'''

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

    
    def registerUser(self, GPP):
        '''Generate user keys (executed by the user).'''
        g = GPP['g']
        ugsk1 = self.group.random()
        ugsk2 = self.group.random()
        ugpk1 = g ** ugsk1
        ugpk2 = g ** ugsk2
        
        
        return ((ugpk1, ugsk2), { 'pk': ugpk2, 'sk': ugsk1 }) # (private, public)

    
    def setupAuthority(self, GPP, authorityid, attributes, authorities):
        '''Generate attribute authority keys (executed by attribute authority)'''
        if authorityid not in authorities:
            alpha = self.group.random()
            beta = self.group.random()
            gamma = self.group.random()
            SK = {'alpha': alpha, 'beta': beta, 'gamma': gamma}
            PK = {
                'e_alpha': pair(GPP['g'], GPP['g']) ** alpha, 
                'g_beta': GPP['g'] ** beta, 
                'g_beta_inv': GPP['g'] ** ~beta
            }
            authAttrs = {}
            authorities[authorityid] = (SK, PK, authAttrs)
        else:
            SK, PK, authAttrs = authorities[authorityid]
        for attrib in attributes:
            if attrib in authAttrs:
                continue
            versionKey = self.group.random() # random or really 'choose' ?
            h = GPP['H'](attrib)
            pk = h ** versionKey
            authAttrs[attrib] = {
                'VK': versionKey, #secret
                'PK1': pk, #public
                'PK2': pk ** SK['gamma'] #public
            }
            PK1 = groupObj.serialize(authAttrs[attrib]['PK1'])
            #print("PK1: ", PK1)
            if debug == True:
                print (type(authAttrs[attrib]['PK1']))
                
                #print (authAttrs[attrib]['PK1'])
                #print (authAttrs[attrib]['PK2'])            
        
            
            
        return (SK, PK, authAttrs)

     
    def keygen(self, GPP, authority, attribute, userObj, USK = None):
        '''Generate user keys for a specific attribute (executed on attribute authority)'''
        if 't' not in userObj:
            userObj['t'] = self.group.random() #private to AA
        t = userObj['t']
        
        ASK, APK, authAttrs = authority
        u = userObj
        if USK is None:
            USK = {}
        if 'K' not in USK or 'KS' not in USK or 'AK' not in USK:
            USK['K'] = \
                (GPP['g'] ** ASK['alpha']) * \
                (GPP['g_a'] ** u['sk']) * \
                (GPP['g_b'] ** t)
            USK['KS'] = GPP['g'] ** t
            USK['AK'] = {}
        AK = (u['pk'] ** (t * ASK['beta'])) * \
            ((authAttrs[attribute]['PK1'] ** ASK['beta']) ** (u['sk'] + ASK['gamma']))
        USK['AK'][attribute] = AK
        '''
        
            '''
        return USK

    
    def encrypt(self, GPP, policy_str, k, authority):
        '''Generate the cipher-text from the content(-key) and a policy (executed by the content owner)'''
        #GPP are global parameters
        #k is the content key (group element based on AES key)
        #policy_str is the policy string
        #authority is the authority tuple
        
        _, APK, authAttrs = authority
        
        policy = self.util.createPolicy(policy_str)
        secret = self.group.random()
        shares = self.util.calculateSharesList(secret, policy)
        shares = dict([(x[0].getAttributeAndIndex(), x[1]) for x in shares])
        
        C1 = k * (APK['e_alpha'] ** secret)
        C2 = GPP['g'] ** secret
        C3 = GPP['g_b'] ** secret
        C = {}
        CS = {}
        D = {}
        DS = {}
        
        for attr, s_share in shares.items():
            k_attr = self.util.strip_index(attr)
            r_i = self.group.random()
            attrPK = authAttrs[attr]
            C[attr] = (GPP['g_a'] ** s_share) * ~(attrPK['PK1'] ** r_i)
            CS[attr] = GPP['g'] ** r_i
            D[attr] = APK['g_beta_inv'] ** r_i
            DS[attr] = attrPK['PK2'] ** r_i
        
        return {'C1': C1, 'C2': C2, 'C3': C3, 'C': C, 'CS': CS, 'D': D, 'DS': DS, 'policy': policy_str}

        
    def decrypt(self, GPP, CT, user):
        '''Decrypts the content(-key) from the cipher-text (executed by user/content consumer)'''
        UASK = user['authoritySecretKeys']
        USK = user['keys']
        usr_attribs = list(UASK['AK'].keys())
        policy = self.util.createPolicy(CT['policy'])
        pruned = self.util.prune(policy, usr_attribs)
        if pruned == False:
            return False
        coeffs = self.util.getCoefficients(policy)
        
        first = pair(CT['C2'], UASK['K']) * ~pair(CT['C3'], UASK['KS'])
        n_a = 1
        
        ugpk1, ugsk2 = USK
        e_gg_auns = 1
        
        for attr in pruned:
            x = attr.getAttributeAndIndex()
            y = attr.getAttribute()
            temp = \
                pair(CT['C'][y], ugpk1) * \
                pair(CT['D'][y], UASK['AK'][y]) * \
                pair(CT['CS'][y], ~(UASK['KS'] ** ugsk2)) * \
                ~pair(GPP['g'], CT['DS'][y])
            e_gg_auns *= temp ** (coeffs[x] * n_a)
        return CT['C1'] / (first / e_gg_auns)

    
    def ukeygen(self, GPP, authority, attribute, userObj):
        '''Generate update keys for users and cloud provider (executed by attribute authority?)'''
        ASK, _, authAttrs = authority
        oldVersionKey = authAttrs[attribute]['VK']
        newVersionKey = oldVersionKey
        while oldVersionKey == newVersionKey:
            newVersionKey = self.group.random()
        authAttrs[attribute]['VK'] = newVersionKey
        
        u_uid = userObj['sk']
        UKs = GPP['H'](attribute) ** (ASK['beta'] * (newVersionKey - oldVersionKey) * (u_uid + ASK['gamma']))
        UKc = (newVersionKey/oldVersionKey, (oldVersionKey - newVersionKey)/(oldVersionKey * ASK['gamma']))
        
        authAttrs[attribute]['PK1'] = authAttrs[attribute]['PK1'] ** UKc[0]
        authAttrs[attribute]['PK2'] = authAttrs[attribute]['PK2'] ** UKc[0]
        
        return { 'UKs': UKs, 'UKc': UKc }

    
    def skupdate(self, USK, attribute, UKs):
        '''Updates the user attribute secret key for the specified attribute (executed by non-revoked user)'''
        USK['AK'][attribute] = USK['AK'][attribute] * UKs

    
    def ctupdate(self, GPP, CT, attribute, UKc):
        '''Updates the cipher-text using the update key, because of the revoked attribute (executed by cloud provider)'''
        CT['C'][attribute] = CT['C'][attribute] * (CT['DS'][attribute] ** UKc[1])
        CT['DS'][attribute] = CT['DS'][attribute] ** UKc[0]

#-------------------------------------
def Deserialize_GPP(jsGPP):
    
    # GPP nhận GPP từ CA 
    # -----------------------------------   
    GPP = {}
    H = lambda x: groupObj.hash(x, G1)
    GPP = {'g': groupObj.deserialize(jsGPP['g'].encode()),
            'g_a': groupObj.deserialize(jsGPP['g_a'].encode()),
            'g_b': groupObj.deserialize(jsGPP['g_b'].encode()),
            }
    GPP['H'] = H
    
    print ("GPP: ", GPP)
    return GPP


def Register_User(GPP,alice):
    maabe = MAABE(groupObj)
    #alice = { 'id': 'alice', 'authoritySecretKeys': {}, 'keys': None, 'set_of_uspk':{} }
    
    #register
    alice['keys'], alice['set_of_uspk'] = maabe.registerUser(GPP) #private , public
    print(alice['set_of_uspk'])
    # we need send for AA user[alice['id']] is set of userPK
    # Serialize {'alice': set_of_uspk{} } send to AA
    #uspk : {'pk':[,] ,'sk': }
    str_sk = groupObj.serialize(alice['set_of_uspk']['sk'])
    str_pk = groupObj.serialize(alice['set_of_uspk']['pk'])
    send_user= {
        'alice': {'pk': str_pk, 'sk': str_sk}
    }

    str_send_user = str(send_user)
    print(str_send_user)


def Deserialize_User_Skey_CA(jsU):
    user_PR = {}
    user_PR ['uid'] = jsU['uid']
    user_PR['uSK']= (groupObj.deserialize(jsU['uSK'][0].encode() ),groupObj.deserialize(jsU['uSK'][1].encode()))
    #uSK_ca = {'uSK': ('1:Wtc2ILIo81dIJ5smx0juGDRQDeMwqikHoO5sDwaDoi7rjk7T7JCqjH7RLPgFlhljooIFbwi9Kx0YZDleyp6XXgA=', '0:NfMQlmEOQI2wywdNzfNM8+pPm3o=')}

    #Id = ID['id']
    #USK = ( )
    print("UserPR: ",user_PR)
    #Ucert  # doi gen cert 
    return user_PR # bổ sung thêm Ucert


def Deserialize_User_Skey_AA(uSK_aa):
    authorityAttributes = ['HEAD-DIRECTOR', 'DIVISIONAL MANAGEMENT', 'CEO', 'CTO', 'CIO', 'BRANCH MANANGER', 'ASSISTANT OF BM', 'CUSTOMER SERVICE', 'RELATIONSHIP MANAGEMENT', 'CONSULTANT', 'CENTRAL', 'PROV1', 'PROV2', 'PROV3', 'PROV4', 'PROV5']
    # uSK_aa = {'K': '1:IlffrUwrFZpem2Rchizi1A/mkkMiR4Fup0/lQSUxhizWGXtwsIh4Edw+9wMd13dVfl0voY3ABi1UwQUXF0N+PAA=', 'KS': '1:fDLoHehzxz6md6A5YqorhnGEOK+ZhkqBvYC6Tn0MGUu/yiLOfL3mA+xGHbfQuHS+ClbCNjFXGI8zZTbZUypBegA=', 'AK': {'HEAD-DIRECTOR': '1:pFzQmuTASQmmPDoeRIzKM/sbb1ZvXkipDUjtPgUq5PIEmWC4f/z7lZndjbnYzteflS9JDFqncD2KfJTMHpW79wE=', 'DIVISIONAL MANAGEMENT': '1:bwdONBATOnfowYL6mgbASz4Mv77cuSWR3hINUt3fKnZuzPwgY6wWGUkZOnjYKopK6ZBw/bYsJO1+HSoOnrBLpgE=', 'CEO': '1:orULTZLew50wBIBneUQEDYG2eljrwxxbti5kgq4fFSbCDX3kg87Imm7IcW+T/EEoc+w9rxKTM9rdq9hDa8S3mAA=', 'CTO': '1:bSNRzdxnYFeJpKWGaPTHjj6AbuIa9Acdd5Z1OMT6rDMfMYtelGbNjMJGaWb2FxF15XcfM663fjsZ7NZK5fdACQE=', 'CIO': '1:ByXfnYrDqX88wOM8s5B4dZUGo5dFU2yHdTu6L7oW8OxLbVchhvwM+w2ufz+I2HXPYKXLznMlELrdVFMWksJO6wA=', 'Branch Manager': '1:ab+rLo2d63DCnJ11NsaKt6DsXrXqrs5yhx5HxaT95dOqA8WuiHeortftwcAFidHT7Sr+hU0VyMsBIacc+CRF+gA=', 'Assistant of BM': '1:chovd/WyKW5XKPkwUQVRbZKpXEeWSL/1dZrzCSFAFkeFcsPLETMyg1Bq79pPGimbTBMvBKW/KMQoT0A3WOzTJQE=', 'Customer Service': '1:LocZ8lSIVWwFl/owtdBKEz2lhVpuQjOkdU3uAyRRiQlqNO5PCdaXBKBuaXgGh2B0gPG25kXcpEpU7+v+AZlQmQA=', 'Relationship Management': '1:DiP+al/FljV3Y0+PuMA6ipy29FOznGq10wneQJ41XXD/u5lfeol8kodFRQz+6RbqiDwb4qSmn0FNzrsnPUoOqwA=', 'Consultant': '1:pBvptNzEcp21Apce+YH1ZZiwfcz7YoY+abI0GQqkOcBudeEQjZtElkaA6wsFrPQdj1+Tcm9GpJD5mDsrLARaUwA=', 'central': '1:OjI67WgjsZ9dG0pr8K9L6aSy6yTHMxv4L6BdjmYlM06yNZGx4jtdgvUyMJk5DrOJeMj5GIUw1Hu+OdaJLIxywwA=', 'prov1': '1:UfijFOxDNbh+INf8IrgDdwEsYeyamoq+ZQUjRHfyJTBOEwds9o86EygnV4W6gnkAgPAhRb4RSPsUyZDD6+4CQQA=', 'prov2': '1:GjzRJRWiWw/FT7NJd8RtmA2hU6b/loTgcL9Vqw1vbmKABgyUbg7OojHMJ6PhnAfhhSb8MPMYvRp0Uk4OgQ5L5gA=', 'prov3': '1:n3/bt65FeH7YRKWax35ZzeOOaEM1L1r57YHrzk96QXmd9xPkJN1cIVIdJbCu/slV7YtAb5jsNNuWupvm6vQP3gE=', 'prov4': '1:n5YUFudGFZyw5FjOT/UtYS+jwk8pw+WKjVOsDDvjH1XWrzfJQePjMKL/y/lR2wY5fmytatVgg6jM+l9h6CDEkgE=', 'prov5': '1:gzBwDVCEkarKo2Q29S1P7kC9+GGJ5bs3mNfe/6loT/MOGcyCI0zM6Wp4Yx9QDHdCqMMO3BqfSKTibDEaIuAaQQA='}}
    uSK = {'K': groupObj.deserialize(uSK_aa['K'].encode()),
            'KS': groupObj.deserialize(uSK_aa['KS'].encode())
    }
    AK = {}
    for attrib in authorityAttributes: #[0:len(authorityAttributes)]:
        AK[attrib] = groupObj.deserialize(uSK_aa['AK'][attrib].encode())
    uSK ['AK'] = AK
    print (uSK)


def Deserialize_User_Pkey_AA(jsAuth):
    #auth_attributes =  ["HEAD-DIRECTOR", "DIVISIONAL MANAGEMENT", "CEO", "CTO", "CIO", "BRANCH MANANGER", "ASSISTANT OF BM", "CUSTOMER SERVICE", "RELATIONSHIP MANAGEMENT", "CONSULTANT", "CENTRAL", "PROV1", "PROV2", "PROV3", "PROV4", "PROV5"]
    auth_attributes = jsAuth['authr']
    authority = {}
    SK = {}
       
    APK = jsAuth['PK'][1]
    APK = { 'e_alpha': groupObj.deserialize(APK['e_alpha'].encode()),
            'g_beta': groupObj.deserialize(APK['g_beta'].encode()),
            'g_beta_inv': groupObj.deserialize(APK['g_beta_inv'].encode())
    }
    PK = jsAuth['PK'][2]
    for attrib in auth_attributes :
        PK1 = groupObj.deserialize(PK[attrib]['PK1'].encode())
        PK2 = groupObj.deserialize(PK[attrib]['PK2'].encode())
        PK [attrib] = {'PK1': PK1,'PK2':PK2}
    authority = (SK, APK, PK)
    #print ("authority: ", authority)
    return authority
    

    
    #PK  = (groupObj.deserialize(PK_recv['PK'][0].encode()), groupObj.deserialize(PK_recv['PK'][1].encode()))
    
    '''
    groupObj.deserialize(PK_recv['PK'])
    PK_recv = {'HEAD-DIRECTOR': {'PK1': '1:U+LrKt2ornJ8PdxjG+zLs1aZ2Ns7I758HbOxOC/UZFdZrRkiOUbNmqAouhSa9a2N0YD35uF5Qefri/X9GgIcwQA=', 'PK2': '1:ZZJOlJ3RvCXhL9VRdZ/sTIqKeCXPQJdSytcjfc9SI3hNnYbcHSgbMC4Zz8Jg19vwOa1svN2hujk4SYEdYI8EHwA='}, 'DIVISIONAL MANAGEMENT': {'PK1': '1:V9CIq9EoBXZ6SBwJvygtMkLo3CdORjYLgKqpQR6RLbGoB260WJw47hQ/y4TxFFaDRCvQtQDI2iSGp0R2PopgfQA=', 'PK2': '1:Ehx2+0cYxrOB9j65bT6dqSedusX5IrN2tR/lMm+lxXdr18/lv2QD5TcLdFb2adJtW9cwVBPRIAKMxGYvFWFBYAE='}, 'CEO': {'PK1': '1:mXpTQva/FAYTVTN/4i5BOqsJ0MipRlFRJqXiOPakq7NUro0zaWdniw9vDNNWKDZlJSBgt3g7skVcwEk1vJwkaAA=', 'PK2': '1:CmqANVh6a1yDiIr4mSNSNvvWFEg/U4dCbvrxM6ibf7S3G05Mc0nqV8c0GR0adv/atNFcZtucIn/nB6cgZ6L6MQE='}, 'CTO': {'PK1': '1:A7hHRRq/guEBsfqBiFw7jKuFtvkm2BGQOzQgapWZZ5ET+ddqXa4BTHX/yo2yLuXadvpayTYksGLzg32eJPeW1gA=', 'PK2': '1:gy9NcQbfSZw5Gdyt6e1JUrUwe3xxlRQ/ArpIebSJ+KhmyLIAAePdQtR7i2awnSJxaE3nyC30PghIQFPZ6EbxPwA='}, 'CIO': {'PK1': '1:BTg3P+EY8qFoVeTN4p5cx7YvmOzVndRCgpFIgUPe/kxlTtE7aKvG3boWAta+8dnQj5DFv86D4bNeMrrYvZBzyAE=', 'PK2': '1:eG1LmfNF77SxUx8QR0UtRDugUurqgiMxAXzyy9fNkgMAnVtVU7dbs3H/G7UY9C6R4+FGPx4jt3XcjxIA9GvSvAE='}, 'Branch Manager': {'PK1': '1:ZukvPvpEGfUQX+tWCTRQ9MDRVM7qEjzRCqMW0KP8x/myoXIsgKWcv6w3B58zMJ5mlLyUa/EphW0iSMA/O6fiwgA=', 'PK2': '1:Ci6oE1x7fWVE6TXXAG2G0oY0ilFzPL/uQPdJeOnl7cF7OelxO1CwODLhQPdRvwuH+aUaIpIU1uZohj8EKjoXIgE='}, 'Assistant of BM': {'PK1': '1:Pccy15cjbeSWQfayR9SD3WBpjdl2cxkw9ZH4wh8A1nIf3aWAsXWUvGwGGlf7MGWTvEgVhCgMM3O1/PLtTWzrzQA=', 'PK2': '1:UL6uNQ/2J6dJ+MJO2TALknhkQGnDLRJhQlDm15kR0sgP3f0jVI6x40GNF7kvfxSKbZJBcNScs8Rm350UJpNoxAA='}, 'Customer Service': {'PK1': '1:NBrLy3Q62IImpOs+Mc2tespXhOpjD92BNpiqld/tYayIVPiJEOI7+8pHzSXpJSZJgw3M1z337+owg1scNFhB0wE=', 'PK2': '1:lSXSuZh5Gh2YQhcOvSXMEDcvKsWclOwg6d8deVEZqgjBxy/iDLDWdsEeZIvjYE+rUhawursr7zbsf5w1GwA9WwA='}, 'Relationship Management': {'PK1': '1:EpX2yNsKl0I4yNbWC5MTS6A4PIe0g1ZLu+zCPUWBffetNOtJj7MFN9cbm9aR5jjuUplY4DfRVN4jdLD57iUHAgA=', 'PK2': '1:KImT0fpEl2qJS5NP0++epCLVy2lvfPKe2Yg1ypReBH/UIuRtCzJ4cYzmb0Lfkz3+ZQCPedF+lHrauUY/wPqJsQE='}, 'Consultant': {'PK1': '1:LAu9p34qHMMp+gbwjQTMGR8vP5l2ijMZK25Zm0FbUj2ri61k7lLZ0/aA38RpbK4s/5cQIQR3eZQ0816jR8q2tAE=', 'PK2': '1:NK6hwMroEBzfS9JIzE4+nntX4RIjSZWh07l/cQGjiXxViFsbmbhnA8KZCOzj14KcHaq+vIBggT/VEus24PETgAA='}, 'central': {'PK1': '1:mt6qu2cdJTnQjSEsr6Foi7cIB+vyhOgoMvE8eYUano44ZL0v6chBY6hwFq9k5+noZHmZMv/i9mdzXaQ+xtJUGQA=', 'PK2': '1:bs/yb0w4JF3/bkuLKxjjjXeg7LqgNOPp7gzwZHsz7ScWSzUc1TkaqLV0Wv5WqM0G/c4DKhXg2yH2AlyWOq/aZwA='}, 'prov1': {'PK1': '1:dj24Q0Ib3HJyUGYeccvotSDIjHlPa+ZpPP7wh0pp3m3uJBhY4XL+5fHmyejYEb0XIYiDOxaW0EuaR6TjJxTTqgE=', 'PK2': '1:VA2bmvoyRZ2RBi+13UkbzQZys+zVt9vWggcEz6+Cx2zpN+eaumLkYWVDhHq2ZZjKBK+w+M4gbc11VVmnh6SRAgA='}, 'prov2': {'PK1': '1:Qigp4VcMwJIa+1+GUf2QPeKhPWNk3Hd485vsst8btPt4/GhIYgPyF5fE6yhS4BPfD5Fg1AJy1CKUKrKpxhHRPwA=', 'PK2': '1:Jwzkb2KdAAUq01Yqd7eoytz2KWuCqxKKwuaQh09wDBx9UBGMH79BLW6lo3y54pypDBojpJsFvr5FmA8OyNUAYQA='}, 'prov3': {'PK1': '1:aEmcmtVIvfTAd3B3aDbLRm9LZU5ntx2cYQlqbsUPEHxwdz/PiPips666mUYrxa1IzdSADh8j5EZ0momvID6JvQA=', 'PK2': '1:U0dNOaQMFQFJDUPvrPTE7wYbEQBGbj1aqVtSQYxAl+cQqSlk8KTlvfnP3HCaVhARx5FB9grZjE0h5yMVQLNoNAE='}, 'prov4': {'PK1': '1:ZOY4pqXx2pfr3TSrWPmKv4Gza5vumtX2uOwuTuL4t/5Y5mXD8oZk1wT24gcMnTxcsspu/dZNLmyDtA9XRwyMYwA=', 'PK2': '1:LCEni48be6Cjh7j+V/MCBAtBCODQhIsdcUy93GDVQE5hT01LiXA2BwL/FIkcy8+G8qtCfb3ovoe9fIGD1taGiAE='}, 'prov5': {'PK1': '1:kBZ5WUC43Spir1IT4WryawO33CH0vFdQq9N7WW0sdOQjHoKIQ3IBLpKnkT0mdDZSKqZ/SEmjrWwnYd6jITwMugA=', 'PK2': '1:G+ex2obGE2cyTrs+uEYCNBHbd4gaVGH7Q28UzujsHDImrU322FzQww9S0TX6JNdOv023muMqm0KegaV8o1fGTAA='}}
    PK_aa = {}
    for attrib in authorityAttributes[0:len(authorityAttributes)]:
        PK_aa[attrib] = {'PK1': groupObj.deserialize(PK_recv[attrib]['PK1'].encode()),
                        'PK2': groupObj.deserialize(PK_recv[attrib]['PK2'].encode())

        }
    '''
    
   # print (PK)
   # return PK


def Deserialize_USK(jsUSK, user_attributes):
    USK = {}
    USK={'K': groupObj.deserialize(jsUSK['K'].encode()),
         'KS': groupObj.deserialize(jsUSK['KS'].encode())}
    tmpUSK = {}
    for attrib in user_attributes:
        tmpUSK[attrib] = groupObj.deserialize(jsUSK['AK'][attrib].encode())
    USK['AK'] = tmpUSK
    print("USK: ", USK)
    return USK


#conn_db = pyodbc.connect("DRIVER={ODBC Driver 17 for SQL Server};server=database,1433;UID=SA;PWD=Pa55w0rd;database=crypto_db;");  

#cursor_db = conn_db.cursor()

# cursor.execute('select * from Branch')
# rows = cursor.fetchall()

'''
r.sendlineafter(b"uid: ", open("uid", "rb").read())

uid = open("uid").read()

with open(f"user-public-key-{uid}.pem", "rb") as f:
    data = f.read().split(b'\n')
    for line in data:
        # print(line)
        r.sendlineafter(b"Input: ", line)
'''

groupObj = PairingGroup('SS512')
maabe = MAABE(groupObj=groupObj)

dec_userkey = {}


def get_key(uid):
    # print("USER NODE: ")
    GPP = {}
    user1_private_CA = {}
    # nhan GPP
    if os.path.isfile("global-params.json"): # nhan tu CA
        jsGPP = {}
        with open ("global-params.json", "r") as f:
            jsGPP = json.load(f)
        f.close()
        GPP = Deserialize_GPP(jsGPP)
        
    #uid = open('uid').read()

    # Nhan usk_ca
    if os.path.isfile(f"user-privatekeyabe-{uid}.json"):  # nhan tu CA de decrypt
        jsU_PR = {}
        with open(f"user-privatekeyabe-{uid}.json", "r") as f:
            jsU_PR = json.load(f)
        f.close()
        user1_private_CA = Deserialize_User_Skey_CA(jsU_PR)


    #list luu tap thuoc tinh cua user:
    user_attributes = ["HEAD-DIRECTOR", "CENTRAL", "PROV5"]    # vi du nhu vay   
    #print (len(user_attributes))

    #send file user info
    if not os.path.isfile (f"user-info-{uid}.json"):   # file nay gui toi AA
        jsUser = {} 
        attr_dict = {}
        jsUser['uid'] = uid # user1_private_CA['uid'] 
        attr_dict = user_attributes
        jsUser['attributes'] = attr_dict
        # print(f"user-info-{uid}: {jsUser}")
        with open (f"user_info-{uid}.json", "w") as f:
            json.dump(jsUser, f)
        f.close()

    # querry abe public key from AA neu node nay la owner (update: owner duoc quy ve thang bank-server-app)
    '''
    context.log_level = 'Debug'     
    r = remote("attr-auth", 2000, ssl=True)

    jsAuth = json.loads(r.recvline().strip().decode())
    authority_enc = Deserialize_User_Pkey_AA(jsAuth)

    r.close()
    '''

    '''
    # nhan publickey cua AA de encrypt:
    jsAuth = {}
    if os.path.isfile("Authority_enc.json"):
        with open("Authority_enc.json", "r") as f:
            jsAuth = json.load(f)
            print("JSON au: ",jsAuth)
        f.close()

    '''

    # Test encryption
    '''
    k = groupObj.random(GT)

    policy_str = '((HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5))'

    CT = maabe.encrypt(GPP, policy_str, k, authority_enc)

    print("CT: ", CT)
    '''


    r = remote("attr-auth", 2001, ssl=True)    # request SK de decrypt

    r.sendlineafter(b"uid: ", uid.encode())

    with open(f"user-info-{uid}.json") as f:
        user_info = f.read()
    f.close()

    r.sendlineafter(b"user_info: ", user_info.encode())
    jsU = json.loads(user_info)

    user_secret_abe = r.recvline().strip().decode()

    jsUSK = json.loads(user_secret_abe)
    user_attributes = jsU['attributes']

    USK = Deserialize_USK(jsUSK, user_attributes)
    #dec_userkey = {}
    dec_userkey['uid'] = uid # user1_private_CA['uid']
    dec_userkey['authoritySecretKeys'] = USK
    dec_userkey['keys'] = (user1_private_CA['uSK'][0],user1_private_CA['uSK'][1])
    # print("dec_userkey: ", dec_userkey)
    # print ("k: ", k)
    # PT1 = maabe.decrypt(GPP, CT, dec_userkey)
    # print ("PT1: ", PT1)
    #jsAuth = json.loads(r.recvline().strip().decode())
    #authority_dec = Deserialize_User_Skey_AA(jsAuth)

    r.close()


from aes_gcm_128_helpers import decrypt_AES_GCM
from cp_abe_services import deserialize_GPP, deserialize_ciphertext
import mysql.connector


def encrypt_datarow(cursor, str_querry):   #cái này gửi lên cloud 
    cursor.execute(str_querry)
    rows = cursor.fetchall()
    enc_data = []
    for row in rows:
        #get data in 1 row of rows
        '''
        plaintext = ""
        for index in range(len(row)):
            if(index == len(row)-1):
                plaintext += str(row[index])
            else:
                plaintext += str(row[index])+'\x00'
        '''

        plaintext = str(row).encode()
        key = groupObj.random(GT)
        key_AES = groupObj.serialize(key)[:16]
        
        # print(f"plaintext: {plaintext}")
        # print(f"key: {key_AES}")

        policy_str = '((HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5))'
        #send key <pairing group> to Encrypt(content key)
        encrypted_key = encrypt_content_key(key, policy_str)
        ret_ciphertext = encrypt_AES_GCM(plaintext, key_AES) # <byte>
        #convert ret_cipher to base64 from bytes
        b64_ret_ciphertext = base64.b64encode(ret_ciphertext) # <byte> of b64
        b64_ret_ciphertext = b64_ret_ciphertext.decode() # string
        b64_encrypted_key = base64.b64encode(encrypted_key.encode()).decode()
        my_tuple= (b64_ret_ciphertext, b64_encrypted_key) # (ciphertext, enc(content k) )
        enc_data.append(my_tuple)

    return enc_data


def decrypt_datarow(cursor, str_querry):
    cursor.execute(str_querry)
    rows = cursor.fetchall()
    dec_data = []

    for row in rows:
        my_tuple = []
        key = decrypt_content_key(row[len(row)-1])
        key_AES = groupObj.serialize(key)[:16]
        for i in range(len(row)-1):
            ciphertext = base64.b64decode(row[i].encode())
            plaintext = decrypt_AES_GCM(ciphertext, key_AES)
            my_tuple+= (plaintext.decode(),)

        '''
        ciphertext = base64.b64decode(row[0].encode())
        key = decrypt_content_key(row[1])
        #print ("key_user: ", key)

        key_AES = groupObj.serialize(key)[:16]
        plaintext = decrypt_AES_GCM(ciphertext, key_AES)
        plaintext = plaintext.decode().split(';')
        '''
        dec_data.append(my_tuple)

    return dec_data


def encrypt_content_key(key, policy_str):
    # key pairing group GT
    maabe = MAABE(groupObj=groupObj)
    '''
    jsAuth = {}
    if os.path.isfile("Authority_enc.json"):
        with open("Authority_enc.json", "r") as f:
            jsAuth = json.load(f)
        f.close()
    authority = deserialize_AA_PK(jsAuth) # tuple
    '''
    authority = authority_enc

    jsGPP = {}
    if os.path.isfile("global-params.json"): #nhan tu CA
        with open ("global-params.json", "r") as f:
            jsGPP = json.load(f)
        f.close()
    GPP = deserialize_GPP(jsGPP)
    k = maabe.encrypt(GPP, policy_str, key, authority)
    k = serialize_ciphertext(k) # convert k to string
    
    # print(k)
    
    return k


def decrypt_content_key(encrypted_key):
    # key pairing group GT
    maabe = MAABE(groupObj=groupObj)
    '''
    jsAuth = {}
    if os.path.isfile("Authority_enc.json"):
        with open("Authority_enc.json", "r") as f:
            jsAuth = json.load(f)
        f.close()
    authority = deserialize_AA_PK(jsAuth) # tuple
    '''

    encrypted_key = base64.b64decode(encrypted_key.encode()).decode()
    encrypted_key = deserialize_ciphertext(encrypted_key)

    jsGPP = {}
    if os.path.isfile("global-params.json"): #nhan tu CA
        with open ("global-params.json", "r") as f:
            jsGPP = json.load(f)
        f.close()
    GPP = deserialize_GPP(jsGPP)
    k = maabe.decrypt(GPP, encrypted_key, dec_userkey)
    #print("k decrypted", k)
    
    return k


'''
config = {
    'host':'democrypto.mysql.database.azure.com',
    'user':'demo',
    'password':'crypto@12345',
    'database':'testsql'
}                           

# Construct connection string

try:
    conn = mysql.connector.connect(**config)
    print("Connection established")
except mysql.connector.Error as err:
    if err.errno == errorcode.ER_ACCESS_DENIED_ERROR:
        print("Something is wrong with the user name or password")
    elif err.errno == errorcode.ER_BAD_DB_ERROR:
        print("Database does not exist")
    else:
        print(err)
else:
    cursor_cloud = conn.cursor()
    
    dec_data = decrypt_datarow(cursor_cloud, "SELECT * FROM Bank")

    
    # Drop previous table of same name if one exists

    cursor_cloud.execute("DROP TABLE IF EXISTS TransactionLog;")
    cursor_cloud.execute("DROP TABLE IF EXISTS Card;")
    cursor_cloud.execute("DROP TABLE IF EXISTS Account;")
    cursor_cloud.execute("DROP TABLE IF EXISTS Branch;")
    cursor_cloud.execute("DROP TABLE IF EXISTS Customer;")
    cursor_cloud.execute("DROP TABLE IF EXISTS Bank;")

    print("Finished dropping table (if existed).")
    #Create table 
    cursor_cloud.execute("create table if not exists Account (cipher_data varchar(200), cipher_key varchar(4096));")
    cursor_cloud.execute("create table if not exists Customer (cipher_data varchar(200), cipher_key varchar(4096));")
    cursor_cloud.execute("create table if not exists Bank (cipher_data varchar(200), cipher_key varchar(4096));")
    cursor_cloud.execute("create table if not exists Branch (cipher_data varchar(200), cipher_key varchar(4096));")
    cursor_cloud.execute("create table if not exists TransactionLog (cipher_data varchar(200), cipher_key varchar(4096));")
    cursor_cloud.execute("create table if not exists Card (cipher_data varchar(200), cipher_key varchar(4096))")

    enc_data = encrypt_datarow(cursor_db,'select * from Bank')
    for i in range (0, len(enc_data)):
        cursor_cloud.execute("INSERT INTO Bank (cipher_data, cipher_key) VALUES ('%s', '%s');" % (enc_data[i][0], enc_data[i][1]))
    enc_data = encrypt_datarow(cursor_db,'select * from Branch')
    for i in range (0, len(enc_data)):
        cursor_cloud.execute("INSERT INTO Branch (cipher_data, cipher_key) VALUES ('%s', '%s');" % (enc_data[i][0], enc_data[i][1]))
    enc_data = encrypt_datarow(cursor_db,'select * from Customer')
    for i in range (0, len(enc_data)):
        cursor_cloud.execute("INSERT INTO Customer (cipher_data, cipher_key) VALUES ('%s', '%s');" %(enc_data[i][0], enc_data[i][1]))
    enc_data = encrypt_datarow(cursor_db,'select * from Account')
    for i in range (0, len(enc_data)):
        cursor_cloud.execute("INSERT INTO Account (cipher_data, cipher_key) VALUES ('%s', '%s');" %(enc_data[i][0], enc_data[i][1]))
    enc_data = encrypt_datarow(cursor_db,'select * from Card')
    for i in range (0, len(enc_data)):
        cursor_cloud.execute("INSERT INTO Card (cipher_data, cipher_key) VALUES ('%s', '%s');" %(enc_data[i][0], enc_data[i][1]))
    enc_data = encrypt_datarow(cursor_db,'select * from TransactionLog')
    for i in range (0, len(enc_data)):
        cursor_cloud.execute("INSERT INTO TransactionLog (cipher_data, cipher_key) VALUES ('%s', '%s');" %(enc_data[i][0], enc_data[i][1]))

    '''

    #insert and enc to send to cloud
'''
    table = input("Enter table: ")
    values = ()
    if table == 'Bank':
        values = inputBank(table, cursor_db)
        cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))

    elif  table == 'Account':
        values = inputAccount(table, cursor_db)
        cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))

    elif table == 'Branch':
        values = inputBranch(table, cursor_db)
        cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))

    elif  table == 'Customer':
        values = inputCustomer(table, cursor_db)
        cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))

    elif table == 'Card':
        values = inputCard(table, cursor_db)
        cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))

    else:
        values = inputTransactionLog(table, cursor_db)
        cursor_cloud.execute(f"INSERT INTO {table} (cipher_data, cipher_key) VALUES ('%s, %s');" %(values[0], values[1]))
    '''

    # dong ket noi toi cloud    
    #conn.commit()
    #cursor_cloud.close()
    #conn.close()

#cursor_db.close()
#conn_db.close()

#Phần này để kết nối với database lấy data raw xử lý
