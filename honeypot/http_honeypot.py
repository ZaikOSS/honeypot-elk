from flask import Flask, request, make_response, render_template_string
import re
import sys
import threading
import time
from datetime import datetime, timedelta

# Importer le logger partagé
try:
    from . import shared_logger
except ImportError:
    import shared_logger

app = Flask(__name__)

# --- CONFIGURATION ---
SERVER_HEADER = "Apache/2.4.41 (Ubuntu)"
PHP_VERSION = "X-Powered-By: PHP/7.4.3"

# --- FUZZING DETECTION CONFIG ---
FUZZ_THRESHOLD = 10          # 10 404s triggers detection
FUZZ_WINDOW = 10             # ...in 10 seconds
fuzz_ips = {}                # Stores IP timestamps
fuzz_lock = threading.Lock()

# --- HTML TEMPLATE ---
LOGIN_PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Corporate Intranet - Admin Login</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #f0f2f5; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .login-container { background-color: white; padding: 40px; border-radius: 8px; box-shadow: 0 4px 12px rgba(0,0,0,0.1); width: 350px; text-align: center; }
        .logo { font-size: 24px; font-weight: bold; color: #1877f2; margin-bottom: 20px; }
        input[type="text"], input[type="password"] { width: 100%; padding: 12px; margin: 10px 0; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 12px; background-color: #1877f2; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 16px; font-weight: bold; }
        button:hover { background-color: #166fe5; }
        .error { color: red; font-size: 14px; margin-top: 10px; text-align: left; }
        .footer { margin-top: 20px; font-size: 12px; color: #777; }
    </style>
</head>
<body>
    <div class="login-container">
        <div class="logo">Secure Admin Portal</div>
        <form method="POST" action="/login">
            <input type="text" name="username" placeholder="Username or Email" required>
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit">Log In</button>
        </form>
        {% if error %}
            <div class="error">{{ error }}</div>
        {% endif %}
        <div class="footer">&copy; 2025 Internal Systems. Authorized Personnel Only.</div>
    </div>
</body>
</html>
"""

def check_fuzzing(ip):
    """
    Vérifie si une IP génère trop d'erreurs 404 rapidement (Gobuster/Dirb).
    Retourne True si c'est du fuzzing.
    """
    with fuzz_lock:
        now = datetime.now()
        if ip not in fuzz_ips:
            fuzz_ips[ip] = []
        
        # Garder seulement les requêtes dans la fenêtre de temps
        valid_requests = [t for t in fuzz_ips[ip] if now - t < timedelta(seconds=FUZZ_WINDOW)]
        valid_requests.append(now)
        fuzz_ips[ip] = valid_requests

        if len(valid_requests) > FUZZ_THRESHOLD:
            return True
        return False

def is_sql_injection(input_str):
    if not input_str: return False
    sqli_patterns = [
        r"['\"]\s*OR\s+['\"]?1['\"]?\s*=\s*['\"]?1", 
        r"UNION\s+SELECT", r"INFORMATION_SCHEMA", r"--", r";\s*DROP\s+TABLE", r"sleep\(\d+\)"
    ]
    for pattern in sqli_patterns:
        if re.search(pattern, input_str, re.IGNORECASE):
            return True
    return False

@app.route('/', methods=['GET'])
def index():
    response = make_response(render_template_string(LOGIN_PAGE))
    response.headers['Server'] = SERVER_HEADER
    return response

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        user_ip = request.remote_addr
        
        # 1. CHECK SQL INJECTION
        if is_sql_injection(username) or is_sql_injection(password):
            # LOGGING EXPLICITE DES INPUTS
            log_data = {
                "source_ip": user_ip, 
                "source_port": request.environ.get('REMOTE_PORT'),
                "method": "POST", 
                "path": "/login",
                "input_username": username,   # <-- On voit ce qu'il a tapé
                "input_password": password,   # <-- On voit ce qu'il a tapé
                "status": "sql_injection_attempt", 
                "alert": "CRITICAL"
            }
            shared_logger.log_event('http', log_data)
            
            fake_sql_error = f"""
            <br /><b>Warning</b>: mysqli_query(): (42000/1064): Syntax error near 
            ''{username}'' at line 1 in <b>/var/www/html/includes/auth.php</b> on line <b>42</b><br />
            """
            return make_response(fake_sql_error, 500)

        # 2. LOG BRUTE FORCE NORMAL
        log_data = {
            "source_ip": user_ip,
            "source_port": request.environ.get('REMOTE_PORT'),
            "method": "POST",
            "path": "/login",
            "input_username": username,
            "input_password": password,
            "status": "failed_login"
        }
        shared_logger.log_event('http', log_data)

        response = make_response(render_template_string(LOGIN_PAGE, error="Invalid credentials."))
        response.headers['Server'] = SERVER_HEADER
        return response

    return render_template_string(LOGIN_PAGE)

@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE'])
def catch_all(path):
    user_ip = request.remote_addr
    user_agent = request.headers.get('User-Agent', 'Unknown')
    
    # Déterminer le statut (Scanner vs Visiteur Perdu)
    is_fuzzing = check_fuzzing(user_ip)
    
    # Détection de signature d'outils connus
    known_scanners = ["gobuster", "dirb", "nikto", "nmap", "sqlmap"]
    tool_detected = any(tool in user_agent.lower() for tool in known_scanners)

    status = "404_not_found"
    if is_fuzzing:
        status = "web_scanning_detected" # Fuzzing par volume
    if tool_detected:
        status = "scanner_tool_detected" # Fuzzing par signature

    log_data = {
        "source_ip": user_ip,
        "source_port": request.environ.get('REMOTE_PORT'),
        "method": request.method,
        "path": request.full_path,
        "user_agent": user_agent,
        "status": status  # <-- C'est ce champ qu'on regarde dans Kibana
    }
    shared_logger.log_event('http', log_data)
    
    response = make_response("404 Not Found", 404)
    response.headers['Server'] = SERVER_HEADER
    return response

def start_server():
    print(f"Démarrage du honeypot HTTP sur 0.0.0.0:80...")
    try:
        cli = sys.modules['flask.cli']
        cli.show_server_banner = lambda *x: None
    except Exception: pass
    
    try:
        app.run(host='0.0.0.0', port=80, debug=False)
    except Exception as e:
        print(f"Erreur fatale du serveur HTTP: {e}")
        sys.exit(1)

if __name__ == '__main__':
    start_server()
