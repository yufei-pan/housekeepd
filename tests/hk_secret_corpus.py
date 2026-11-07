"""Made-up key-folder files, made-up secrets (label -> value), and made-up log lines. No real value anywhere.

The core is a public repo and GitHub scans pushes for key formats, so every value in a key format is built from
pieces ("sk-or-" "v1-" + ..., "-----BEGIN " "PRIVATE KEY-----"): no literal in this file matches one."""
import base64, json, random, string
rnd = random.Random(11)
B62 = string.ascii_letters + string.digits
def r(alpha, n): return "".join(rnd.choice(alpha) for _ in range(n))
HEX = "0123456789abcdef"
G = ["AIza" + r(B62 + "_-", 35) for _ in range(3)]
OR = "sk-or-" "v1-" + r(HEX, 64)
ANT = "sk-ant-api03-" + r(B62 + "_-", 60)
PROJ = "sk-proj-" + r(B62 + "_-", 48)
DBPW_KEY = r(B62, 16)
AWS_ID = "AKIA" + r(string.ascii_uppercase + string.digits, 16)
AWS_SECRET = r(B62 + "+/", 40)
FRP_TOK = r(B62, 20)
PEM_BODY = [base64.b64encode(bytes(rnd.randrange(256) for _ in range(48))).decode() for _ in range(5)] + ["Zm9vYmFyYmF6cXV4"]
PEM = "-----BEGIN " "PRIVATE KEY-----\n" + "\n".join(PEM_BODY) + "\n-----END " "PRIVATE KEY-----\n"
PKID = r(HEX, 40)
SLACK_TOK = r(B62, 24)
SLACK = "https://hooks.chat.example.com/services/T0%s/B0%s/%s" % (r("ABCDEFGHJK", 8), r("ABCDEFGHJK", 8), SLACK_TOK)
K8S_PW = base64.b64encode(b"Hunter-Two-2024").decode()
DOCKER_LONG = base64.b64encode(b"alice:Summer24!").decode()          # 20 chars
DOCKER_SHORT = base64.b64encode(b"alice:hunt").decode()               # 16 chars, padded
DOCKER_TINY = base64.b64encode(b"k:pw12").decode()                     # 8 chars
UUID_SECRET = "3f2b9c1e-7a4d-4e8b-9c1a-5d6e7f8a9b0c"

SECRETS = {   # label: value
 "bare API key file (AIza)": G[0],
 "env OPENROUTER_API_KEY=sk-or": OR,
 "toml api_key = sk-ant": ANT,
 "toml [api_keys] openai = sk-proj (plain name)": PROJ,
 "env DB_PASSWORD=<16 random>": DBPW_KEY,
 "env DB_PASS=<human with !>": "Summer2024!x",
 "aws_access_key_id": AWS_ID,
 "aws_secret_access_key (40, has /+)": AWS_SECRET,
 "frpc auth.token = <20 random>": FRP_TOK,
 "frpc token = <human words> (token name)": "correcthorsebattery",
 "rclone secret = <human 15> (secret name)": "Hunter-Two-2024",
 "client_secret = <human with !>": "Summer2024!xyz",
 "sa.json private_key_id hex40": PKID,
 **{"sa.json PEM line %d" % i: line for i, line in enumerate(PEM_BODY[:5])},
 "PEM short last line (16)": PEM_BODY[5],
 "docker auth base64 user:pass (20)": DOCKER_LONG,
 "docker auth base64 user:pass (16, padded)": DOCKER_SHORT,
 "docker auth base64 user:pass (8)": DOCKER_TINY,
 "netrc password (15, -)": "Hunter-Two-2025",
 "pgpass password (12)": "Summer2024pw",
 "compose POSTGRES_PASSWORD (human -)": "Hunter-Two-2024x",
 "yaml secrets: / db: hunterhunter (section only)": "hunterhunter",
 "toml [passwords] forgejo = Summer2024! (section only)": "Summer2024!",
 "smtp_password = <human !>": "Mail-Pass-2024!",
 "key_passphrase = <words with spaces>": "correct horse battery staple",
 "bare passphrase file with spaces (restic/borg)": "tidy lemon orbit 42 sunset",
 "bare password file, symbol, no spaces (Forgejo)": "Fj-pass_2024-xyz!",
 "bare passphrase file, no spaces": "tidy-lemon-orbit-42-sunset",
 "one-line JSON password": "Summer2024!json",
 "k8s secret data base64": K8S_PW,
 ".my.cnf password=": "Hunter-Two-2024y",
 "slack webhook token (in URL)": SLACK_TOK,
 "PGPASSWORD=<human> (no separator in name)": "Pg-Pass-2024!",
 "plain name, human pw (known limitation)": "P@ssw0rd-2024",
 "uuid under plain name (client_secret-like id)": UUID_SECRET,
}

FILES = {
 "gemini": "\n".join(G) + "\n",
 "openrouter.env": "OPENROUTER_API_KEY=%s\n" % OR,
 "myapp.toml": '[server]\nlisten = "0.0.0.0:9001"\nmodel = "gemini-2.5-flash"\nbase_url = "https://router.example.com/api/v1"\napi_key = "%s"\n' % ANT,
 "api.toml": '[api_keys]\nopenai = "%s"\n\n[passwords]\nforgejo = "Summer2024!"\n' % PROJ,
 "db.env": "# database for the app\nDB_HOST=localhost\nDB_USER=postgres\nDB_PASSWORD=%s\nDB_PASS=Summer2024!x\nDB_NAME=appdata\nBIND=127.0.0.1\n" % DBPW_KEY,
 "aws": "[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = us-east-1\n" % (AWS_ID, AWS_SECRET),
 "frpc.toml": 'serverAddr = "relay.example.net"\nserverPort = 7000\nauth.token = "%s"\n\n[[proxies]]\nname = "webapp-web"\ntype = "tcp"\nlocalIP = "127.0.0.1"\nlocalPort = 8080\n' % FRP_TOK,
 "frpc-old.ini": "[common]\nserver_addr = relay.example.net\ntoken = correcthorsebattery\n",
 "rclone.conf": "[s3remote]\ntype = s3\nprovider = AWS\nregion = eu-central-1\nsecret = Hunter-Two-2024\n",
 "oauth-app.env": "CLIENT_ID=app-client-42\nclient_secret = Summer2024!xyz\n",
 "sa.json": json.dumps({"type": "service_account", "project_id": "my-project-123", "private_key_id": PKID, "private_key": PEM,
     "client_email": "bot@my-project-123.iam.example.com", "client_id": "123456789012345678901",
     "auth_uri": "https://accounts.example.com/o/oauth2/auth", "token_uri": "https://oauth2.api.example.com/token",
     "auth_provider_x509_cert_url": "https://www.api.example.com/oauth2/v1/certs"}, indent=2),
 "docker-config.json": json.dumps({"auths": {"https://registry.example.com/v1/": {"auth": DOCKER_LONG},
     "registry.example.net": {"auth": DOCKER_SHORT}, "registry.local:5000": {"auth": DOCKER_TINY}}}, indent=2),
 "netrc": "machine git.example.org login pan password Hunter-Two-2025\n",
 "pgpass": "db.internal:5432:app:appuser:Summer2024pw\n",
 "compose.yaml": "services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_USER: app\n      POSTGRES_PASSWORD: Hunter-Two-2024x\n    volumes:\n      - /var/lib/postgresql/16/main:/data\n",
 "app.yaml": "database:\n  host: db.internal\n  port: 5432\nservices:\n  - name: webapp-web\nsecrets:\n  db: hunterhunter\nenvironment:\n  LOG_LEVEL: debug\n",
 "smtp.ini": "[smtp]\nauth_method = password\nhost = mail.example.net\nuser = alerts@example.net\nsmtp_password = Mail-Pass-2024!\n",
 "tls.toml": '[tls]\nssl_key = "/etc/ssl/private/server.key"\nkey_path = "/home/alice/.ssh/id_ed25519"\npassword_file = "/etc/app/db.pass"\nkey_passphrase = "correct horse battery staple"\n',
 "restic.password": "tidy lemon orbit 42 sunset\n",
 "forgejo.password": "Fj-pass_2024-xyz!\n",
 "borg.passphrase": "tidy-lemon-orbit-42-sunset\n",
 "app.json": '{"user":"alice","password":"Summer2024!json","url":"https://api.example.com/v1"}\n',
 "k8s-secret.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db-secret\ntype: Opaque\ndata:\n  password: %s\n" % K8S_PW,
 "my.cnf": "[client]\nuser=root\npassword=Hunter-Two-2024y\nhost=localhost\n",
 "hooks.toml": 'webhook = "%s"\n' % SLACK,
 "pg.env": "PGPASSWORD=Pg-Pass-2024!\nPGHOST=db.internal\n",
 "oauth.json": json.dumps({"token_type": "Bearer", "token_expiry": 1793520000, "token_ttl": 86400000}, indent=2),
 "models.toml": 'model = "claude-sonnet-4-5-20250929"\nlocal = "Qwen3-Coder-30B-A3B-Instruct-GGUF"\nproject = "my-gcp-project-123456"\n'
                'data_dir = "/var/lib/postgresql/16/main"\nbackups = "/srv/backups1"\n',
 "misc.conf": "note = P@ssw0rd-2024\nclient = %s\n" % UUID_SECRET,
 "README": "Keys for the home servers. Rotate this secret regularly.\nThe backup zip is password protected.\n",
 "id_ed25519.pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI%s alice@laptop\n" % r(B62, 43),
}

LOGS = [
 "postgresql.service: Main process exited, code=exited, status=1/FAILURE",
 "connection to server at \"localhost\" (127.0.0.1), port 5432 failed: Connection refused",
 "nginx: upstream 127.0.0.1:8080 timed out", "google.auth: refresh failed for storage.api.example.com: 503",
 "frpc: login to server failed: dial tcp relay.example.net:7001: i/o timeout", "error: OPENROUTER_API_KEY is not set",
 "myapp: model gemini-2.5-flash returned 429 from https://router.example.com/api/v1", "S3 region us-east-1 unreachable",
 "proxy [webapp-web] start error: port already used", "gcloud: project my-project-123 not found",
 "using claude-sonnet-4-5-20250929 for the look", "loaded Qwen3-Coder in 4 s", "pg: /var/lib/postgresql/16/main is full",
 "POST https://oauth2.api.example.com/token 400 invalid_grant", "error connecting to database: timeout",
 "loading secrets: 3 found", "environment: production", "services: 4 running",
 "sshd[42]: Failed password for root from 192.0.2.9 port 51234 ssh2",
 "nginx: cannot load certificate key \"/etc/ssl/private/server.key\"", "Load key \"/home/alice/.ssh/id_ed25519\": invalid format",
 "app: cannot read /etc/app/db.pass", "cache expires at 1793520000", "rclone: s3remote: region eu-central-1 slow",
 "docker: pull from https://registry.example.com/v1/ failed", "mail: auth to mail.example.net as alerts@example.net failed",
 "client app-client-42 refused", "ssh-ed25519 key for alice@laptop accepted", "smtp: auth_method password not offered",
 "compose: image postgres:16 pulled", "the backup zip is password protected", "token_type Bearer expired",
 "project my-gcp-project-123456 quota", "/srv/backups1 is full", "machine git.example.org unreachable",
 "PGHOST=db.internal not reachable", "metadata name db-secret updated", "kind Secret applied",
]
