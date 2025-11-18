import paramiko
import socket
import sys
import threading
import requests
import time
import subprocess  # Needed for testing Seccomp
import os          # Needed for testing AppArmor
from datetime import datetime, timedelta

# Importer le logger partagé
try:
    from . import shared_logger
except ImportError:
    import shared_logger

# --- Configuration Honeypot ---
SERVER_ADDRESS = '0.0.0.0'
SERVER_PORT = 22
HOST_KEY_FILE = 'server_key.pem'

# --- CONFIGURATION: UTILISATEURS AUTORISÉS ---
ALLOWED_CREDS = {
    'root': '123456',
    'admin': 'password',
    'user': '1234',
    'zaikos': 'password' 
}

# --- FILESYSTEM SIMULÉ ---
# Structure: "chemin": ["fichier1", "fichier2"]
FAKE_FS = {
    "~": ["Desktop", "Downloads", "Documents", "passwords.txt", "log.txt"],
    "~/Desktop": ["bank_details.pdf", "resume.docx"],
    "~/Downloads": ["installer.exe", "movie.mp4"],
    "~/Documents": ["project_notes.txt"]
}

# --- Configuration Bonus Brute-Force ---
BRUTEFORCE_THRESHOLD = 5
BRUTEFORCE_TIMEFRAME_SEC = 60
WEBHOOK_URL = "" 
ip_attempts = {}
attempts_lock = threading.Lock()

# Générer une clé de serveur
try:
    host_key = paramiko.RSAKey(filename=HOST_KEY_FILE)
except IOError:
    print("Génération d'une nouvelle clé de serveur SSH...")
    host_key = paramiko.RSAKey.generate(2048)
    host_key.write_private_key_file(HOST_KEY_FILE)

def check_bruteforce(ip):
    with attempts_lock:
        now = datetime.now()
        if ip not in ip_attempts:
            ip_attempts[ip] = []
        valid_attempts = [t for t in ip_attempts[ip] if now - t < timedelta(seconds=BRUTEFORCE_TIMEFRAME_SEC)]
        valid_attempts.append(now)
        ip_attempts[ip] = valid_attempts

        if len(valid_attempts) > BRUTEFORCE_THRESHOLD:
            log_data = {
                "source_ip": ip, "source_port": 0, "username": "N/A", "password": "N/A",
                "status": "bruteforce_detected", "attempt_count": len(valid_attempts)
            }
            shared_logger.log_event('ssh', log_data)
            ip_attempts[ip] = []

class HoneypotAuthHandler(paramiko.ServerInterface):
    def __init__(self, client_address):
        self.client_ip = client_address[0]
        self.client_port = client_address[1]

    def check_auth_password(self, username, password):
        is_allowed = False
        if username in ALLOWED_CREDS and ALLOWED_CREDS[username] == password:
            is_allowed = True
        
        status = "login_successful" if is_allowed else "failed_auth"

        log_data = {
            "source_ip": self.client_ip,
            "source_port": self.client_port,
            "username": username,
            "password": password,
            "status": status,
            "auth_type": "password"
        }
        shared_logger.log_event('ssh', log_data)
        
        if not is_allowed:
            check_bruteforce(self.client_ip)
            return paramiko.AUTH_FAILED
        
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return 'password'

    def check_channel_request(self, kind, chanid):
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        return True

class HoneypotConnection(threading.Thread):
    def __init__(self, client, client_address):
        super().__init__()
        self.client = client
        self.client_address = client_address
        self.cwd = "~" 

    def run(self):
        print(f"SSH: Connexion de {self.client_address[0]}")
        try:
            transport = paramiko.Transport(self.client)
            transport.add_server_key(host_key)
            auth_handler = HoneypotAuthHandler(self.client_address)
            transport.start_server(server=auth_handler)

            channel = transport.accept(20)
            if channel is not None:
                channel.send("\r\nWelcome to Ubuntu 20.04.6 LTS (GNU/Linux 5.4.0-150-generic x86_64)\r\n\r\n")
                channel.send(" * Documentation:  https://help.ubuntu.com\r\n")
                channel.send("System information as of " + datetime.now().strftime("%a %d %b %Y %H:%M:%S UTC") + "\r\n\r\n")
                
                cmd_buffer = ""
                
                while True:
                    prompt = f"root@server:{self.cwd}# "
                    channel.send(prompt)

                    while True:
                        try:
                            char = channel.recv(1).decode('utf-8', 'ignore')
                            if not char:
                                return 

                            if char == '\r':
                                channel.send('\r\n')
                                cmd = cmd_buffer.strip()
                                if cmd:
                                    self.handle_command(channel, cmd)
                                cmd_buffer = ""
                                break 

                            elif char == '\x7f' or char == '\x08': 
                                if len(cmd_buffer) > 0:
                                    cmd_buffer = cmd_buffer[:-1]
                                    channel.send('\x08 \x08') 
                            
                            else:
                                cmd_buffer += char
                                channel.send(char)
                                
                        except socket.timeout:
                            continue
                        except Exception:
                            return
                
                channel.close()
            transport.close()
        except Exception as e:
            pass
        finally:
            self.client.close()

    def handle_command(self, channel, full_cmd):
        """Traite la commande, met à jour l'état et envoie la fausse réponse."""
        
        # 1. Log la commande
        log_data = {
            "source_ip": self.client_address[0],
            "source_port": self.client_address[1],
            "status": "command_shell",
            "command": full_cmd,
            "current_dir": self.cwd
        }
        shared_logger.log_event('ssh', log_data)

        # 2. Parser la commande
        parts = full_cmd.split()
        cmd = parts[0]
        args = parts[1:] if len(parts) > 1 else []

        # --- COMMANDES DE TEST DE SÉCURITÉ (CACHÉES) ---
        if cmd == "test_seccomp":
            channel.send("[TEST] Attempting to execute real /bin/ls (Should Fail if Seccomp works)...\r\n")
            try:
                # Tente d'exécuter une vraie commande système.
                # Si Seccomp fonctionne, execve est bloqué -> Crash ou PermissionError
                subprocess.check_output(['/bin/ls', '/'])
                channel.send("[FAIL] Seccomp failed! I could execute /bin/ls.\r\n")
            except Exception as e:
                # C'est ce qu'on veut : une erreur !
                channel.send(f"[SUCCESS] Execution Blocked: {str(e)}\r\n")
            return

        if cmd == "test_apparmor":
            channel.send("[TEST] Attempting to read real /etc/shadow (Should Fail if AppArmor works)...\r\n")
            try:
                with open('/etc/shadow', 'r') as f:
                    data = f.read()
                channel.send("[FAIL] AppArmor failed! I read /etc/shadow.\r\n")
            except PermissionError:
                channel.send("[SUCCESS] AppArmor blocked access (Permission Denied).\r\n")
            except Exception as e:
                channel.send(f"[SUCCESS] Access Blocked: {str(e)}\r\n")
            return

        # --- COMMANDES STANDARD ---

        if cmd == "exit":
            channel.close()
            return

        elif cmd == "ls":
            files = FAKE_FS.get(self.cwd, [])
            output = "  ".join(files) + "\r\n"
            channel.send(output)

        elif cmd == "cd":
            if not args:
                self.cwd = "~"
            else:
                target = args[0]
                if target == "..":
                    if self.cwd != "~":
                        self.cwd = "~"
                elif target.startswith("/"):
                    channel.send(f"-bash: cd: {target}: No such file or directory\r\n")
                else:
                    potential_path = f"{self.cwd}/{target}"
                    if potential_path in FAKE_FS:
                        self.cwd = potential_path
                    else:
                        channel.send(f"-bash: cd: {target}: No such file or directory\r\n")

        elif cmd == "pwd":
            real_path = self.cwd.replace("~", "/root")
            channel.send(f"{real_path}\r\n")

        elif cmd == "cat":
            if not args:
                return
            filename = args[0]
            
            if "passwords.txt" in filename:
                channel.send("root:123456\nadmin:password\nzaikos:password\r\n")
            elif "log.txt" in filename:
                channel.send("[INFO] System started.\n[WARN] Low memory.\r\n")
            elif "project_notes.txt" in filename:
                channel.send("TODO: Hack the mainframe.\nTODO: Buy milk.\r\n")
            elif filename not in FAKE_FS.get(self.cwd, []):
                channel.send(f"cat: {filename}: No such file or directory\r\n")
            else:
                channel.send(f"(Binary file {filename} content hidden)\r\n")

        elif cmd == "whoami":
            channel.send("root\r\n")
        
        elif cmd == "id":
            channel.send("uid=0(root) gid=0(root) groups=0(root)\r\n")

        else:
            channel.send(f"-bash: {cmd}: command not found\r\n")

def start_server():
    """Fonction de démarrage pour le thread SSH."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((SERVER_ADDRESS, SERVER_PORT))
        sock.listen(100)
        print(f"Démarrage du honeypot SSH sur {SERVER_ADDRESS}:{SERVER_PORT}...")

        while True:
            client, client_address = sock.accept()
            HoneypotConnection(client, client_address).start()

    except Exception as e:
        print(f"Erreur fatale du socket SSH: {e}")
        sys.exit(1)
