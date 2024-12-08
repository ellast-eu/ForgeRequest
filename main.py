import tkinter as tk
from tkinter import Listbox
import threading
import io
import sys
import re
from scapy.all import scapy, packet, load_layer, ifaces, sniff, IP, TCP, UDP, ICMP, ARP, sr1, sr, send
from scapy.layers.inet6 import IPv6
from scapy.utils import wrpcap
import ssl
import random

try:
    from scapy.layers.inet import IGMP, GRE  # Importer IGMP et GRE de manière explicite
except ImportError:
    IGMP = None  # Si IGMP n'est pas disponible, le définir sur None
    GRE = None  # Si GRE n'est pas disponible, le définir sur None

class SnifferApp:
    def __init__(self, root):
        # self.interfaceChoose=-1

        # # Affiche liste des device interfaces a l'aide des index de scapy
        # for self.indexIntList in self.indexInterfaceList:
            # print(str(self.indexIntList)+" : "+ifaces.dev_from_index(self.indexIntList).name)
            # if(ifaces.dev_from_index(self.indexIntList).name.find("Wi-Fi") != -1):
                # self.interfaceChoose=self.indexIntList
        
        # load_layer('http')
        load_layer('tls')
        
        self.capture_event = threading.Event()
        
        self.root = root
        self.root.title("Sniffer Application")

        # Configure la fenêtre pour une taille dynamique
        self.root.geometry("800x600")  # Taille initiale
        self.root.minsize(600, 400)  # Taille minimale

        # Frame pour la partie supérieure (entrée de commande)
        self.frame_top = tk.Frame(self.root)
        self.frame_top.pack(fill=tk.X, padx=10, pady=5)

        # Entrée pour envoyer la commande
        self.command_input = tk.Entry(self.frame_top, width=50)
        self.command_input.pack(side=tk.LEFT, padx=10, expand=True, fill=tk.X)
        self.command_input.bind("<Return>", self.on_enter_key)  # Associer la touche "Entrée"
        self.command_input.bind("<KeyRelease>", self.update_command_suggestions)
         
        # Liste déroulante pour afficher les suggestions d'historique
        self.suggestions_listbox = Listbox(self.root, height=5)
        self.suggestions_listbox.pack(fill=tk.X, padx=10, pady=5)
        self.suggestions_listbox.pack_forget()  # Cachez la liste au début
        self.suggestions_listbox.bind("<ButtonRelease-1>", self.on_suggestion_select)

        # Bouton pour envoyer la commande
        self.send_button = tk.Button(self.frame_top, text="Send", command=self.send_command)
        self.send_button.pack(side=tk.LEFT, padx=10)

        # Frame pour la partie inférieure (liste des erreurs et sortie de commande)
        self.frame_bottom = tk.Frame(self.root)
        self.frame_bottom.pack(fill=tk.BOTH, padx=10, pady=5, expand=True)

        # Listbox pour afficher les requêtes et les erreurs
        self.listbox = tk.Listbox(self.frame_bottom, height=10, width=50, bg="black", fg="white")
        self.listbox.pack(side=tk.LEFT, fill=tk.BOTH, padx=10, expand=True)

        # Ajout d'une Scrollbar pour la listbox
        self.listbox_scroll = tk.Scrollbar(self.frame_bottom, orient=tk.VERTICAL, command=self.listbox.yview)
        self.listbox.config(yscrollcommand=self.listbox_scroll.set)
        self.listbox_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # Textbox pour afficher les détails du débogage et sortie des commandes
        self.debug_output = tk.Text(self.frame_bottom, height=10, width=50, bg="black", fg="white")
        self.debug_output.pack(side=tk.RIGHT, fill=tk.BOTH, padx=10, expand=True)

        # Ajout d'une Scrollbar pour la TextBox
        self.debug_output_scroll = tk.Scrollbar(self.frame_bottom, orient=tk.VERTICAL, command=self.debug_output.yview)
        self.debug_output.config(yscrollcommand=self.debug_output_scroll.set)
        self.debug_output_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # Frame pour les boutons (Capture, History, Exit)
        self.frame_buttons = tk.Frame(self.root)
        self.frame_buttons.pack(fill=tk.X, padx=10, pady=5)

        # Bouton pour démarrer et arrêter la capture
        self.capture_button = tk.Button(self.frame_buttons, text="Start Capture", command=self.toggle_capture)
        self.capture_button.pack(side=tk.LEFT, padx=10)

        # Bouton pour envoyer l'historique des commandes
        self.history_button = tk.Button(self.frame_buttons, text="History", command=self.copy_history_to_clipboard)
        self.history_button.pack(side=tk.LEFT, padx=10)

        # Sélecteur pour le nombre d'entrées à copier dans le presse-papier
        self.history_selector = tk.Spinbox(self.frame_buttons, from_=0, to=256, width=5)
        self.history_selector.pack(side=tk.LEFT, padx=10)
        
         # Bouton pour sauvegarder les paquets capturés au format PCAP
        self.save_button = tk.Button(self.frame_buttons, text="Save Capture", command=self.save_capture_as_pcap)
        self.save_button.pack(side=tk.LEFT, padx=10)

        # Bouton pour réinitialiser les interfaces réseau
        self.reset_button = tk.Button(self.frame_buttons, text="Reset Interfaces", command=self.reset_interfaces)
        self.reset_button.pack(side=tk.LEFT, padx=10)

        # Bouton pour quitter l'application
        self.exit_button = tk.Button(self.frame_buttons, text="Exit", command=self.exit_application)
        self.exit_button.pack(side=tk.LEFT, padx=10)

        # Internal flags for control
        self.is_capture_running = False
        self.sniffer_thread = None
        self.packet_history = []  # Liste pour l'historique des paquets capturés
        self.command_history = []  # Historique des commandes envoyées
        
        self.capture_button.config(state=tk.DISABLED)
        self.save_button.config(state=tk.DISABLED)
        self.reset_button.config(state=tk.DISABLED)
        
        self.indexInterfaceList=self.getListIndexDeviceInterface()
        
        for self.indexIntList in self.indexInterfaceList:
            # Ajouter le paquet à l'historique
            packet_info = f"{ifaces.dev_from_index(self.indexIntList).name} -> index : {self.indexIntList}"
            self.packet_history.append((packet_info, ifaces.dev_from_index(self.indexIntList)))

            # Mettre à jour la Listbox avec l'information du paquet
            self.listbox.insert(tk.END, packet_info)
            self.listbox.yview(tk.END)
            
        self.listbox.bind("<ButtonRelease-1>", self.selectedInterfaceInList)
    
    def sendTLSV13Request(self):
        # tcp = TCP(dport=443, sport=1024)
        # tls = TLS(version=0x0303, client_hello=True)
        # http = HTTP(version="1.1", method="GET", path="notepad-plus-plus.org/downloads/")

        # packet = Ether() / IP(dst="notepad-plus-plus.org") / tcp / tls / http

        # tls.handshake_type = 1  # ClientHello
        # tls.cipher_suite = 0x1302  # TLS_AES_128_GCM_SHA256
        # tls.extensions.append(TLSExtension(compression=0, renegotiation_info=b""))

        # http.headers.append(HTTPHeader(name="Host", value="notepad-plus-plus.org"))
        # http.headers.append(HTTPHeader(name="User-Agent", value="Mozilla/5.0"))
        # http.body = b"GET notepad-plus-plus.org/downloads/ HTTP/1.1\r\n\r\n"

        # sendp(packet, verbose=0)
        
        # Define the forged HTTP request
        
        # # Paramètres de la requête HTTP
        # host = "www.example.com"
        # port = 443
        # http_request = b"GET / HTTP/1.1\r\n"
        # http_request += b"Host: www.example.com\r\n"
        # http_request += b"User-Agent: CustomClient/1.0\r\n"
        # http_request += b"Accept: text/html\r\n"
        # http_request += b"Connection: close\r\n"
        # http_request += b"\r\n"  # Fin des entêtes HTTP
        
        # Créez une connexion socket TLSv1.3
        # context = ssl.create_default_context()
        # context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1  # Désactiver les versions TLS inférieures à 1.2
        # context.set_ciphers("TLS_AES_128_GCM_SHA256") # Utiliser le chiffrement TLSv1.3
        
        # context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # context.minimum_version = ssl.TLSVersion.TLSv1_3
        # context.protocol = ssl.PROTOCOL_TLS_CLIENT
        # context.set_ciphers('TLS_AES_128_GCM_SHA256')  # Example of specifying a cipher suite
        
        # # Path to your CA certificate bundle (e.g., 'ca-bundle.crt')
        # ca_cert_path = 'www.example.org.crt'

        # # Create an SSL context with the custom CA certificates
        # context = ssl.create_default_context(cafile=ca_cert_path)
        
        # # Connexion à l'hôte en TLS
        # connection = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=host)
        # connection.connect((host, port))

        # # Send a request, read the response, etc.
        # connection.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        # response = connection.recv(4096)
        # print(response)

        # # Close the connection
        # connection.close()
        
        # Définir l'IP source IPv6 personnalisée et les ports
        src_ip = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"  # Exemple d'IP source IPv6
        dst_ip = "2606:2800:21f:cb07:6820:80da:af6b:8b2c"  # Exemple d'IP destination (IPv6) d'un serveur
        src_port = 12345  # Port source personnalisé
        dst_port = 443  # Port de destination (HTTPS)
        seq_num = 1000  # Numéro de séquence initial

        # Créer une demande SYN pour commencer la négociation TCP avec IPv6
        syn = IPv6(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port, flags="S", seq=seq_num)

        print(ifaces.dev_from_index(self.interfaceChoose).name)
        
        # conf.iface=ifaces.dev_from_index(self.interfaceChoose)
        
        # Envoyer la demande SYN et attendre une réponse (SYN-ACK)
        # syn_ack = sr1(syn)
        
        send(syn,iface=ifaces.dev_from_index(self.interfaceChoose))

        # Étape 2: Réception du paquet SYN-ACK du serveur
        # print("Attente de la réponse SYN-ACK du serveur...")
        # syn_ack = sniff(iface=ifaces.dev_from_index(self.interfaceChoose),filter=f"ipv6 and tcp and src {dst_ip} and dst port {dst_port} and tcp[tcpflags] == tcp-syn+tcp-ack", count=1)
        # print("SYN-ACK reçu : ", syn_ack[0].show())

        # Si SYN-ACK reçu, envoyer un ACK pour établir la connexion
        ack = IPv6(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port, flags="A", seq=syn_ack.ack, ack=syn_ack.seq + 1)
        send(ack)

        # Maintenant que la connexion TCP est établie, vous pouvez envoyer des données (simulant un échange TLS)
        # Ces données doivent être envoyées sous forme brute, car Scapy ne gère pas directement TLS.
        data = b"GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n"
        tls_data_packet = IPv6(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port, flags="PA", seq=ack.ack, ack=syn_ack.seq + 1) / data

        # Envoyer les données (simulées pour TLS, mais non chiffrées)
        send(tls_data_packet)
    
    def getListIndexDeviceInterface(self):
        self.interfaces=str(ifaces)
        self.listIntValueSpt=self.interfaces.split("\nlibpcap  ")
        self.listIntValueSpt.pop(0)
        self.indexInterfaceList=[]
        for self.valueGet in self.listIntValueSpt:
            self.indexInterfaceList.append(int(self.valueGet.split(" ")[0]))

        return self.indexInterfaceList
        
    def selectedInterfaceInList(self,event):
        selected_index = self.listbox.curselection()
        if selected_index:
            selected_packet = self.packet_history[selected_index[0]][1]
            
        self.interfaceChoose=selected_packet.index
        
        self.packet_history.clear()
        self.listbox.delete(0, 'end')
        self.listbox.unbind("<ButtonRelease-1>")
        self.capture_button.config(state=tk.NORMAL)
        self.save_button.config(state=tk.NORMAL)
        self.reset_button.config(state=tk.NORMAL)
        # Lier un événement de sélection dans la listbox pour afficher les détails du paquet
        self.listbox.bind("<ButtonRelease-1>", self.display_packet_details)
        
    def on_suggestion_select(self, event=None):
        """Replace the current command input with the selected suggestion."""
        selected_command = self.suggestions_listbox.get(self.suggestions_listbox.curselection())
        self.command_input.delete(0, tk.END)  # Clear current input
        self.command_input.insert(tk.END, selected_command)  # Insert selected suggestion
        self.suggestions_listbox.pack_forget()  # Hide the suggestion list after selection
        
    def update_command_suggestions(self, event=None):
        """Met à jour la liste des suggestions d'historique de commandes"""
        query = self.command_input.get().lower()
        
        # Filtrer les commandes de l'historique en fonction de l'entrée
        self.command_suggestions = [cmd for cmd in self.command_history if cmd.lower().startswith(query)]
        
        # Si l'utilisateur tape quelque chose, afficher les suggestions
        if self.command_suggestions:
            self.suggestions_listbox.delete(0, tk.END)  # Vider la liste actuelle
            for suggestion in self.command_suggestions:
                self.suggestions_listbox.insert(tk.END, suggestion)  # Ajouter les suggestions à la liste
            self.suggestions_listbox.pack(fill=tk.X, padx=10, pady=5)  # Afficher la liste
        else:
            self.suggestions_listbox.pack_forget()  # Cacher la liste si aucune suggestion
    
    def select_suggestion(self, event):
        """Lorsque l'utilisateur clique sur une suggestion, l'insère dans l'input"""
        selected_index = self.suggestions_listbox.curselection()
        if selected_index:
            suggestion = self.suggestions_listbox.get(selected_index)
            self.command_input.delete(0, tk.END)
            self.command_input.insert(tk.END, suggestion)
            self.suggestions_listbox.pack_forget()  # Cacher la liste des suggestions
        
    def save_capture_as_pcap(self):
        """Sauvegarder tous les paquets capturés dans un fichier .pcap"""
        if self.packet_history:
            file_path = "capture.pcap"
            # Filtrer seulement les paquets dans le bon format Scapy
            packets_to_save = [packet[1] for packet in self.packet_history if isinstance(packet[1], scapy.packet.Packet)]
            wrpcap(file_path, packets_to_save)  # Sauvegarder dans le fichier
            self.debug_output.insert(tk.END, f"Capture saved as {file_path}\n")
            self.debug_output.yview(tk.END)
        else:
            self.debug_output.insert(tk.END, "No packets to save.\n")
            self.debug_output.yview(tk.END)

    def reset_interfaces(self):
        """Réinitialiser la liste des interfaces réseau et les afficher dans la Listbox"""
        self.indexInterfaceList = self.getListIndexDeviceInterface()  # Récupérer la liste d'interfaces mise à jour
        self.packet_history.clear()  # Réinitialiser l'historique des paquets capturés
        self.listbox.delete(0, tk.END)  # Réinitialiser la Listbox
        self.listbox.unbind("<ButtonRelease-1>")
        self.listbox.bind("<ButtonRelease-1>", self.selectedInterfaceInList)

        # Remettre à jour la Listbox avec les interfaces disponibles
        for self.indexIntList in self.indexInterfaceList:
            packet_info = f"{ifaces.dev_from_index(self.indexIntList).name} -> index : {self.indexIntList}"
            self.packet_history.append((packet_info, ifaces.dev_from_index(self.indexIntList)))
            self.listbox.insert(tk.END, packet_info)
            self.listbox.yview(tk.END)

        self.debug_output.insert(tk.END, "Interfaces reset.\n")
        self.debug_output.yview(tk.END)
    
    def check_ip_address(self,ip_str):
        ipv4_pattern = r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
        ipv6_pattern = r"^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$"
        if re.match(ipv4_pattern, ip_str):
            return "IPv4"
        elif re.match(ipv6_pattern, ip_str):
            return "IPv6"
        else:
            return "Invalid"

    def is_valid_mac_address(self,mac_str):
        self.mac_address_regex = r"^(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})$"
        return bool(re.match(mac_address_regex, mac_str))
            
    def validateIP(self,IP1,IP2):
        if(self.check_ip_address(IP1) != "Invalid" and self.check_ip_address(IP2) != "Invalid"):
            return True
        else:
            return False
            
    def validatePort(self, portStr):
        if re.match(r"^[+-]?[0-9]+$", my_string):
            my_integer = int(portStr)
            if my_integer < 65536 and my_integer > 0:
                return True
            else :
                return False
        else:
            return False
            
    def validProto(self, protoStr,getProtoNameByindex = False):
        listProto=["1","ICMP (Internet Control Message Protocol)","6","TCP (Transmission Control Protocol)","17","UDP (User Datagram Protocol)","41","IPv6 (Internet Protocol version 6)","58","IPv6-ICMP (ICMP for IPv6)","50","IPSEC-ESP (Encap Security Payload)","51","IPSEC-AH (Authentication Header)","47","GRE (General Routing Encapsulation)","73","RSPF (Radio Shortest Path First)"]
        helpProto="List protocol :\r\n"
        if getProtoNameByindex == False:
            for i in range(0, len(listProto), 2):
                helpProto+=listProto[i]+":"+listProto[i+1]+"\r\n"
                if(protoStr == listProto[i]):
                    return int(listProto[i])
            return helpProto+"\r\n"
        else:
            for i in range(0, len(listProto), 2):
                print(protoStr+"-"+listProto[i])
                if(protoStr == listProto[i]):
                    return listProto[i+1]
            return ""
            
    def is_integer(self,x):
        return isinstance(x, int)
    
    def send_command(self):
        command = self.command_input.get()
        if command:
            self.command_input.delete(0, tk.END)
            res = re.findall(r'[^"\s]\S*|".*?"', command)
            if(len(res) > 0):
                match(res[0].lower()):
                    case "help":
                        self.debug_output.insert(tk.END, f"Help : start, stop, ip, ether\n")
                    case "start":
                        if(len(res) > 1 and res[1] == "capture" and self.is_capture_running == False):
                            self.start_capture()
                            self.debug_output.insert(tk.END, f"Start capture Sent\n")
                            self.debug_output.yview(tk.END)
                        elif(len(res) > 1 and res[1] == "capture" and self.is_capture_running):
                            self.debug_output.insert(tk.END, f"Capture already start\n")
                            self.debug_output.yview(tk.END)
                        else:
                            self.debug_output.insert(tk.END, f"Allow command : start capture\n")
                    case "stop":
                        if(len(res) > 1 and res[1] == "capture" and self.is_capture_running):
                            self.stop_capture()
                            self.debug_output.insert(tk.END, f"Stop capture Sent\n")
                            self.debug_output.yview(tk.END)
                        elif(len(res) > 1 and res[1] == "capture" and self.is_capture_running == False):
                            self.debug_output.insert(tk.END, f"Capture already stop\n")
                            self.debug_output.yview(tk.END)
                        else:
                            self.debug_output.insert(tk.END, f"Allow command : stop capture\n")
                    case "ip":
                        if(len(res) == 4 and self.validateIP(res[1],res[2])):
                            result=self.validProto(res[3])
                            if self.is_integer(result):
                                self.ip_packet = IP(src=res[1],dst=res[2],proto=result)
                                self.debug_output.insert(tk.END, f"IP configure to src={res[1]},dst={res[2]},proto={self.validProto(str(result),True)}\n")
                            else:
                                self.debug_output.insert(tk.END, f"Help : ip <IP source> <IP destination> <Index Protocol>\n")
                                self.debug_output.insert(tk.END, result)
                        else:
                            self.debug_output.insert(tk.END, f"Help : ip <IP source> <IP destination> <Index Protocol>\n")
                    case "ether":
                        if(len(res) == 3 and self.is_valid_mac_address(res[1]) and self.is_valid_mac_address(res[2])):
                            if 'ethernet_frame' in locals():
                                self.ethernet_frame.src=res[1]
                                self.ethernet_frame.dst=res[2]
                            else:
                                self.ethernet_frame = Ether(src=res[1],dst=res[2])
                        else:
                            self.debug_output.insert(tk.END, f"Help : ether <MacAddress source> <MacAddress destination>\n")
                    case "sendtlsv13":
                        self.debug_output.insert(tk.END, f"Send TLS v1.3 start\n")
                        if(len(res) == 1):
                            self.sendTLSV13Request();
                            self.debug_output.insert(tk.END, f"Send TLS v1.3 sucess\n")
                        else:
                            self.debug_output.insert(tk.END, f"Help : sendTLSv13\n")
                    # case "port":
                        # if(len(res) == 4 and self.validatePort(res[1]) and self.validatePort(res[2])):
                            # self.ethernet_frame = Ether(src=res[1],dst=res[2])
                        # else:
                            # self.debug_output.insert(tk.END, f"Help : ether <MacAddress source> <MacAddress destination>\n")
                        
            # self.debug_output.insert(tk.END, f"Command Sent: {command}\n")
            # self.debug_output.yview(tk.END)
            # Ajouter la commande à l'historique
            self.command_history.append(command)
            
            self.suggestions_listbox.pack_forget()

    def on_enter_key(self, event=None):
        """Envoie la commande à la Textbox et nettoie l'input box lorsqu'on appuie sur Entrée"""
        self.send_command()

    def toggle_capture(self):
        """Alterne l'état de la capture (démarrer ou arrêter)"""
        if self.is_capture_running:
            self.stop_capture()
        else:
            self.start_capture()

    def start_capture(self):
        """Démarrer la capture de paquets"""
        self.capture_event.clear()  # Réinitialiser l'événement pour démarrer la capture
        self.reset_button.config(state=tk.DISABLED)
        self.is_capture_running = True
        self.capture_button.config(text="Stop Capture")  # Change le texte du bouton
        self.sniffer_thread = threading.Thread(target=self.capture,args=(self.interfaceChoose,))
        self.sniffer_thread.start()
        self.debug_output.insert(tk.END, "Capture started\n")
        self.debug_output.yview(tk.END)

    def stop_capture(self):
        """Arrêter la capture de paquets"""
        self.capture_event.set()
        self.reset_button.config(state=tk.NORMAL)
        self.is_capture_running = False
        self.capture_button.config(text="Start Capture")  # Change le texte du bouton
        if self.sniffer_thread:
            self.sniffer_thread.join()  # Attendre que le thread se termine
        self.debug_output.insert(tk.END, "Capture stopped\n")
        self.debug_output.yview(tk.END)

    def capture(self,interfaceChoose):
        """Capture les paquets en utilisant Scapy et les affiche dans la Listbox"""
        sniff(iface=ifaces.dev_from_index(interfaceChoose),prn=self.handle_packet, stop_filter=self.stop_capture_condition)

    def stop_capture_condition(self, packet):
        """Condition pour arrêter la capture"""
        return self.capture_event.is_set()

    def handle_packet(self, packet):
        # Vérification de la couche IP (IPv4 ou IPv6)
        if IP in packet:  # Si le paquet utilise IPv4
            ip_src = packet[IP].src
            ip_dst = packet[IP].dst
            proto = packet[IP].proto
        elif IPv6 in packet:  # Si le paquet utilise IPv6
            ip_src = packet[IPv6].src
            ip_dst = packet[IPv6].dst
            proto = packet[IPv6].nh  # "nh" pour next header, équivalent au protocole dans IPv6
        else:
            return  # Si le paquet n'a pas de couche IP ou IPv6, on quitte la fonction

        # Obtenir les ports source et destination pour les paquets TCP/UDP
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        else:
            src_port = dst_port = "N/A"  # Pas de ports pour ICMP, ARP, etc.

        # Déterminer le type de protocole
        if proto == 6:
            proto_str = "TCP"
        elif proto == 17:
            proto_str = "UDP"
        elif proto == 1:
            proto_str = "ICMP"
        elif proto == 2054:
            proto_str = "ARP"
        elif IGMP and proto == 2:  # IGMP est importé explicitement
            proto_str = "IGMP"
        elif GRE and proto == 47:  # GRE est importé explicitement
            proto_str = "GRE"
        else:
            # Pour les paquets IPv6, on peut avoir des types différents dans "nh"
            if proto == 58:
                proto_str = "ICMPv6"
            elif proto == 41:
                proto_str = "IPv6-in-IPv6"  # Tunnel IPv6
            elif proto == 43:
                proto_str = "Routing Header"
            else:
                proto_str = f"Unknown ({proto})"

        # Ajouter le paquet à l'historique
        packet_info = f"{ip_src}:{src_port} -> {ip_dst}:{dst_port} | {proto_str}"
        self.packet_history.append((packet_info, packet))

        # Mettre à jour la Listbox avec l'information du paquet
        self.listbox.insert(tk.END, packet_info)
        self.listbox.yview(tk.END)

    def display_packet_details(self, event):
        """Afficher les détails du paquet sélectionné dans la Textbox"""
        selected_index = self.listbox.curselection()
        if selected_index:
            selected_packet = self.packet_history[selected_index[0]][1]

            # Capturer la sortie de show() dans une chaîne de caractères
            output = io.StringIO()
            sys.stdout = output  # Rediriger la sortie vers StringIO
            selected_packet.show()  # Cela écrit dans la sortie redirigée
            sys.stdout = sys.__stdout__  # Rétablir la sortie standard

            # Afficher les détails du paquet à la suite des messages précédents dans la TextBox
            self.debug_output.insert(tk.END, f"\nDetails of selected packet:\n{output.getvalue()}")  # Ajout des détails
            self.debug_output.yview(tk.END)

    def copy_history_to_clipboard(self):
        """Copier l'historique des commandes dans le presse-papier"""
        num_commands = int(self.history_selector.get())
        history_to_copy = self.command_history[-num_commands:] if num_commands > 0 else self.command_history
        clipboard_text = "\n".join(history_to_copy)

        # Copier dans le presse-papier sans utiliser pyperclip
        self.root.clipboard_clear()
        self.root.clipboard_append(clipboard_text)
        self.debug_output.insert(tk.END, "History copied to clipboard\n")
        self.debug_output.yview(tk.END)

    def exit_application(self):
        """Quitter l'application"""
        self.is_capture_running = False
        if self.sniffer_thread and self.sniffer_thread.is_alive():
            self.sniffer_thread.join()  # Assurer que le thread se termine
        self.root.quit()

# Main program
if __name__ == "__main__":
    root = tk.Tk()
    app = SnifferApp(root)
    root.mainloop()
