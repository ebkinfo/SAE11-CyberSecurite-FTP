from scapy.all import *

login= None
mdp = None
Port = None
nom = None
donnes = b""
compteur = 0
deja_vu = set()  # numéros de paquets déjà reçus (pour ignorer les retransmissions)

def recup_tout(paquets):
    global login, mdp, Port, nom, donnes, deja_vu  

    if Raw in paquets and TCP in paquets:
        payload = paquets[Raw].load
        sport = paquets[TCP].sport
        dport = paquets[TCP].dport

        if sport == 21 or dport == 21:
            if b"USER" in payload:
                login = payload.decode("UTF8").split(sep=None)[1] #C'est une liste on lui associe la valeur de l'index 1 à login
                print("Le login :",login)
            elif b"PASS" in payload:
                mdp = payload.decode("UTF8").split(sep=None)[1]  #C'est une liste on lui associe la valeur de l'index 1 à mdp
                print("Mot de passe :", mdp)


            lst_port = payload.decode("UTF8", errors="ignore").split(sep=None)
            if len(lst_port) > 1 and lst_port[0] == "PORT": #on fait les test nécéssaires vu quon sait que sa doit etre une liste à 2 éléments
                Quotient = int(payload.decode("UTF8").split(sep=None)[1].split(",")[4]) #On met sous forme de liste l'adresse Ip est les ports pour mieux manipuler
                Reste = int(payload.decode("UTF8").split(sep=None)[1].split(",")[5]) #meme chose
                Port=Quotient*256 + Reste #calcul final
                nom = None
                donnes =b""
                deja_vu = set() #on repart à zéro pour le nouveau transfert
                print("le port est :",Port)


            if b"RETR" in payload: #En FTP (File Transfer Protocol), la commande RETR (Retrieve = récupérer) sert à demander au serveur de t'envoyer (télécharger) un fichier depuis le serveur vers le client.
                lst_nomfichier = payload.decode("UTF8", errors="ignore").split(sep=None) #ignore les octers inutiles avec errors="ignore"
                if len(lst_nomfichier) >= 2 and lst_nomfichier[0] == "RETR": #la condition car c'est une liste ['RETR','nom fichier']
                    nom = lst_nomfichier[1]
                    print("le nom du fichier est :",nom)

        elif Port is not None and (sport== Port or dport == Port ):
            seq = paquets[TCP].seq
            if seq not in deja_vu:            #on ignore les paquets retransmis
                deja_vu.add(seq)
                donnes+=bytes(payload)

    # on écrit le fichier quand la connexion de DONNÉES se ferme (FIN)
    # (en dehors du "if Raw" car le paquet FIN n'a souvent pas de données)
    if TCP in paquets and Port is not None:
        if (paquets[TCP].sport == Port or paquets[TCP].dport == Port) and paquets[TCP].flags & 0x01:
            if nom is not None and donnes != b"":
                f = open(nom, "wb") #ecriture binaire
                f.write(donnes)
                f.close()
                print("fichier enrengister :",nom,"(", len(donnes),"octets )")
                donnes =b""


sniff(
    iface="Intel(R) Ethernet Connection (14) I219-LM",
    filter="tcp",
    prn=recup_tout,
    store=False
)