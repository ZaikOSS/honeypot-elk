import os
import sys
import subprocess # IMPORTANT: Nécessaire pour le test Seccomp
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer

# Importer le logger partagé
try:
    from . import shared_logger
except ImportError:
    import shared_logger

# Dossier racine pour le Honeypot FTP (dans le conteneur)
FTP_ROOT = "/tmp/ftp_honey"

def setup_fake_files():
    """Crée un dossier avec de faux fichiers pour appâter l'attaquant."""
    if not os.path.exists(FTP_ROOT):
        os.makedirs(FTP_ROOT)

    # Dictionnaire des fichiers leurres
    fake_files = {
        "confidential.txt": "User: admin\nPass: SuperSecret123!",
        "employee_salaries_2025.csv": "Name,Salary,Role\nAlice,50000,Dev\nBob,60000,Manager\n",
        "network_diagram.png": "(Fake binary content for PNG image...)",
        "backup.zip": "(Fake binary content for ZIP archive...)",
        "test_seccomp.log": "This file triggers a Seccomp test.",
        "test_apparmor.log": "This file triggers an AppArmor test."
    }

    for filename, content in fake_files.items():
        file_path = os.path.join(FTP_ROOT, filename)
        if not os.path.exists(file_path):
            with open(file_path, "w") as f:
                f.write(content)

    print(f"FTP: Fichiers leurres générés dans {FTP_ROOT}")

class HoneypotFTPHandler(FTPHandler):
    """
    Handler FTP qui logue les activités suspectes ET permet les tests de sécurité.
    """

    def on_connect(self):
        shared_logger.log_event('ftp', {"source_ip": self.remote_ip, "source_port": self.remote_port, "status": "connect"})

    def on_login(self, username):
        shared_logger.log_event('ftp', {"source_ip": self.remote_ip, "source_port": self.remote_port, "username": username, "status": "login_successful"})

    def on_login_failed(self, username, password):
        shared_logger.log_event('ftp', {"source_ip": self.remote_ip, "source_port": self.remote_port, "username": username, "password": password, "status": "failed_auth"})

    def on_file_sent(self, file):
        filename = os.path.basename(file)
        shared_logger.log_event('ftp', {"source_ip": self.remote_ip, "source_port": self.remote_port, "command": "DOWNLOAD", "filename": filename, "status": "file_stolen"})

    def on_file_received(self, file):
        filename = os.path.basename(file)
        shared_logger.log_event('ftp', {"source_ip": self.remote_ip, "source_port": self.remote_port, "command": "UPLOAD", "filename": filename, "status": "malware_upload_attempt"})
    
    def on_incomplete_file_sent(self, file): pass
    def on_incomplete_file_received(self, file): self.on_file_received(file)

    # --- 1. INTERCEPTION DES TESTS DE SECURITE (RETR) ---
    def ftp_RETR(self, path):
        filename = os.path.basename(path)

        # TEST SECCOMP
        if filename == "test_seccomp.log":
            try:
                # Tente d'exécuter une commande système (interdit par Seccomp)
                subprocess.check_output(['/bin/ls', '/'])
                self.respond("550 [FAIL] Seccomp failed! I executed /bin/ls.")
            except Exception as e:
                # Si ça plante, c'est un SUCCES
                self.respond(f"550 [SUCCESS] Seccomp BLOCKED execution: {e}")
            return

        # TEST APPARMOR
        if filename == "test_apparmor.log":
            try:
                # Tente de lire /etc/shadow (interdit par AppArmor)
                with open('/etc/shadow', 'r') as f:
                    data = f.read()
                self.respond("550 [FAIL] AppArmor failed! I read /etc/shadow.")
            except PermissionError:
                # Si permission denied, c'est un SUCCES
                self.respond("550 [SUCCESS] AppArmor BLOCKED access to /etc/shadow.")
            except Exception as e:
                self.respond(f"550 [SUCCESS] Blocked: {e}")
            return

        # Si ce n'est pas un test, téléchargement normal
        super().ftp_RETR(path)

    # --- 2. INTERCEPTION DES ATTAQUES HACKER ---

    def ftp_SITE(self, line):
        """Capture 'SITE EXEC' (RCE)."""
        cmd = f"SITE {line}"
        status = "command_unknown"
        if "EXEC" in line.upper():
            status = "rce_attempt_detected"
        
        log_data = {"source_ip": self.remote_ip, "source_port": self.remote_port, "command": cmd, "status": status}
        shared_logger.log_event('ftp', log_data)
        self.respond(f'500 Command "SITE {line.upper()}" not understood.')

    def ftp_CWD(self, path):
        """Capture Directory Traversal."""
        if ".." in path or "/etc" in path or "%" in path:
            log_data = {"source_ip": self.remote_ip, "source_port": self.remote_port, "command": f"CWD {path}", "status": "directory_traversal_attempt"}
            shared_logger.log_event('ftp', log_data)
            self.respond('550 No such file or directory.')
        else:
            super().ftp_CWD(path)

    def ftp_PORT(self, line):
        """Capture Port Scanning."""
        log_data = {"source_ip": self.remote_ip, "source_port": self.remote_port, "command": f"PORT {line}", "status": "port_scan_attempt"}
        shared_logger.log_event('ftp', log_data)
        super().ftp_PORT(line)

    def ftp_SYST(self, line):
        """Capture System Fingerprinting."""
        log_data = {"source_ip": self.remote_ip, "source_port": self.remote_port, "command": "SYST", "status": "fingerprinting"}
        shared_logger.log_event('ftp', log_data)
        super().ftp_SYST(line)

def start_server():
    setup_fake_files()
    authorizer = DummyAuthorizer()
    authorizer.add_user("admin", "password", FTP_ROOT, perm="elradfmwM")
    authorizer.add_anonymous(FTP_ROOT, perm="elr")

    handler = HoneypotFTPHandler
    handler.authorizer = authorizer
    handler.banner = "220 Microsoft FTP Service"
    
    # Passive ports
    handler.passive_ports = range(21100, 21110)

    server_address = ('0.0.0.0', 21)
    server = FTPServer(server_address, handler)
    server.max_cons = 256
    server.max_cons_per_ip = 5

    print(f"Démarrage du honeypot FTP sur 0.0.0.0:21...")
    try:
        server.serve_forever()
    except Exception as e:
        print(f"Erreur fatale du serveur FTP: {e}")
        sys.exit(1)

if __name__ == '__main__':
    start_server()
