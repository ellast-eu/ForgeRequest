import tkinter as tk
import threading
import io
import sys
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP

try:
    from scapy.layers.inet import IGMP, GRE  # Importer IGMP et GRE de manière explicite
except ImportError:
    IGMP = None  # Si IGMP n'est pas disponible, le définir sur None
    GRE = None  # Si GRE n'est pas disponible, le définir sur None

class SnifferApp:
    def __init__(self, root):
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

        # Bouton pour quitter l'application
        self.exit_button = tk.Button(self.frame_buttons, text="Exit", command=self.exit_application)
        self.exit_button.pack(side=tk.LEFT, padx=10)

        # Internal flags for control
        self.is_capture_running = False
        self.sniffer_thread = None
        self.packet_history = []  # Liste pour l'historique des paquets capturés
        self.command_history = []  # Historique des commandes envoyées

        # Lier un événement de sélection dans la listbox pour afficher les détails du paquet
        self.listbox.bind("<ButtonRelease-1>", self.display_packet_details)

        # 
        indexInterfaceList=getListIndexDeviceInterface()
        self.interfaceChoose = interfaceChoose
        interfaceChoose=-1
        for indexIntList in indexInterfaceList:
            print(str(indexIntList)+" : "+ifaces.dev_from_index(indexIntList).name)
            if(ifaces.dev_from_index(indexIntList).name.find("Wi-Fi") != -1):
                interfaceChoose=indexIntList
        if(interfaceChoose != -1):
            forgeMyPacket(ifaces.dev_from_index(interfaceChoose).name)

else:
    print("No interface found")

    def getListIndexDeviceInterface(self):
        interfaces=str(ifaces)
        listIntValueSpt=interfaces.split("\nlibpcap  ")
        listIntValueSpt.pop(0)
        indexInterfaceList=[]
        for valueGet in listIntValueSpt:
            indexInterfaceList.append(int(valueGet.split(" ")[0]))
        return indexInterfaceList

    def send_command(self):
        command = self.command_input.get()
        if command:
            self.command_input.delete(0, tk.END)
            self.debug_output.insert(tk.END, f"Command Sent: {command}\n")
            self.debug_output.yview(tk.END)
            # Ajouter la commande à l'historique
            self.command_history.append(command)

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
        self.is_capture_running = True
        self.capture_button.config(text="Stop Capture")  # Change le texte du bouton
        self.sniffer_thread = threading.Thread(target=self.capture)
        self.sniffer_thread.start()
        self.debug_output.insert(tk.END, "Capture started\n")
        self.debug_output.yview(tk.END)

    def stop_capture(self):
        """Arrêter la capture de paquets"""
        self.is_capture_running = False
        self.capture_button.config(text="Start Capture")  # Change le texte du bouton
        if self.sniffer_thread:
            self.sniffer_thread.join()  # Attendre que le thread se termine
        self.debug_output.insert(tk.END, "Capture stopped\n")
        self.debug_output.yview(tk.END)

    def capture(self):
        """Capture les paquets en utilisant Scapy et les affiche dans la Listbox"""
        sniff(prn=self.handle_packet, stop_filter=self.stop_capture_condition, store=0)

    def stop_capture_condition(self, packet):
        """Condition pour arrêter la capture"""
        return not self.is_capture_running

    def handle_packet(self, packet):
        """Traitement des paquets capturés par Scapy"""
        if IP in packet:
            ip_src = packet[IP].src
            ip_dst = packet[IP].dst
            proto = packet[IP].proto

            # Obtenir les ports source et destination pour les paquets TCP/UDP
            if TCP in packet:
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
            elif UDP in packet:
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
            else:
                src_port = dst_port = "N/A"  # Pas de ports pour ICMP, ARP, etc.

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
