import hashlib
import tkinter as tk
from tkinter import messagebox
from zxcvbn import zxcvbn
import math
import json, os
import pyotp
import qrcode
from PIL import Image, ImageTk
from datetime import datetime

USER_FILE = "users.json"
SECURITY_LOG_FILE = "security_log.json"
PENDING_USERS = {}
FAILED_ATTEMPTS = {}
MAX_ATTEMPTS = 3
COMMON_PASSWORDS = ["123456", "password", "qwerty", "admin", "letmein", "welcome"]

# =========================
# User DB Functions
# =========================
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def create_qr_code(username, secret):
    """Generate QR code, save it, and display in Tkinter popup"""
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="PasswordCheckerApp")
    qr = qrcode.make(uri)
    filename = f"{username}_qr.png"
    qr.save(filename)

    top = tk.Toplevel()
    top.title(f"Scan QR for {username}")
    img = Image.open(filename)
    img = img.resize((250, 250))
    tk_img = ImageTk.PhotoImage(img)
    lbl = tk.Label(top, image=tk_img)
    lbl.image = tk_img
    lbl.pack(padx=10, pady=10)
    tk.Label(top, text=f"Scan this QR in your Authenticator app for {username}").pack(pady=5)

def load_users():
    if not os.path.exists(USER_FILE):
        users = {
            "admin": {
                "role": "admin",
                "approved": True,
                "locked": False,
                "password_hash": hash_password("Admin@123"),
                "totp_secret": pyotp.random_base32()
            },
            "user": {
                "role": "user",
                "approved": True,
                "locked": False,
                "password_hash": hash_password("User@123"),
                "totp_secret": pyotp.random_base32()
            }
        }
        with open(USER_FILE, "w") as f:
            json.dump(users, f, indent=4)
    else:
        with open(USER_FILE, "r") as f:
            users = json.load(f)
    return users

def save_users():
    with open(USER_FILE, "w") as f:
        json.dump(USER_DB, f, indent=4)

def log_security_event(event: str):
    log_entry = {"time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "event": event}
    logs = []
    if os.path.exists(SECURITY_LOG_FILE):
        with open(SECURITY_LOG_FILE, "r") as f:
            try:
                logs = json.load(f)
            except:
                logs = []
    logs.append(log_entry)
    with open(SECURITY_LOG_FILE, "w") as f:
        json.dump(logs, f, indent=4)

USER_DB = load_users()

def verify_password(stored_hash: str, entered_password: str) -> bool:
    return stored_hash == hash_password(entered_password)

def check_password_strength(password: str) -> dict:
    result = zxcvbn(password)
    score_map = {0: "Very Weak", 1: "Weak", 2: "Fair", 3: "Strong", 4: "Very Strong"}
    guesses = result["guesses"]
    entropy_bits = round(math.log2(guesses)) if guesses > 0 else 0
    return {
        "score": score_map[result["score"]],
        "entropy": entropy_bits,
        "suggestions": result["feedback"]["suggestions"]
    }

def is_common_password(password: str) -> bool:
    return password.lower() in COMMON_PASSWORDS

# =========================
# GUI App
# =========================
class PasswordCheckerApp:
    def __init__(self, master):
        self.master = master
        self.master.title("Password Strength Checker (Secure)")
        self.master.geometry("650x650")
        self.user = None

        # Login Frame
        self.login_frame = tk.Frame(master)
        self.login_frame.pack(pady=30)

        tk.Label(self.login_frame, text="Username").grid(row=0, column=0, padx=10, pady=5)
        self.username_entry = tk.Entry(self.login_frame)
        self.username_entry.grid(row=0, column=1)

        tk.Label(self.login_frame, text="Password").grid(row=1, column=0, padx=10, pady=5)
        self.password_entry = tk.Entry(self.login_frame, show="*")
        self.password_entry.grid(row=1, column=1)

        tk.Button(self.login_frame, text="Login", command=self.login).grid(row=2, columnspan=2, pady=5)
        tk.Button(self.login_frame, text="Register", command=self.show_register).grid(row=3, columnspan=2, pady=5)

        # Registration Frame
        self.register_frame = tk.Frame(master)
        tk.Label(self.register_frame, text="New Username").grid(row=0, column=0, padx=10, pady=5)
        self.new_user_entry = tk.Entry(self.register_frame)
        self.new_user_entry.grid(row=0, column=1)

        tk.Label(self.register_frame, text="New Password").grid(row=1, column=0, padx=10, pady=5)
        self.new_pass_entry = tk.Entry(self.register_frame, show="*")
        self.new_pass_entry.grid(row=1, column=1)

        tk.Button(self.register_frame, text="Submit Request", command=self.register_user).grid(row=2, columnspan=2, pady=10)
        tk.Button(self.register_frame, text="Back", command=self.back_to_login).grid(row=3, columnspan=2, pady=5)

        # OTP Frame
        self.otp_frame = tk.Frame(master)
        tk.Label(self.otp_frame, text="Enter OTP from Authenticator").grid(row=0, column=0, padx=10, pady=5)
        self.otp_entry = tk.Entry(self.otp_frame)
        self.otp_entry.grid(row=0, column=1)
        tk.Button(self.otp_frame, text="Verify OTP", command=self.verify_otp).grid(row=1, columnspan=2, pady=10)

        # Main App Frame
        self.main_frame = tk.Frame(master)
        self.welcome_label = tk.Label(self.main_frame, text="", fg="green")
        self.welcome_label.pack(pady=10)

        tk.Label(self.main_frame, text="Enter a password to check strength:").pack(pady=10)
        self.check_entry = tk.Entry(self.main_frame, width=40, show="*")
        self.check_entry.pack()
        tk.Button(self.main_frame, text="Check Password", command=self.evaluate_password).pack(pady=10)
        self.result_label = tk.Label(self.main_frame, text="", fg="blue", justify="left")
        self.result_label.pack(pady=10)
        self.logout_button = tk.Button(self.main_frame, text="Logout", command=self.logout)

    # =====================
    # Navigation
    # =====================
    def show_register(self):
        self.login_frame.pack_forget()
        self.register_frame.pack(pady=30)

    def back_to_login(self):
        self.register_frame.pack_forget()
        self.login_frame.pack(pady=30)

    def logout(self):
        self.main_frame.pack_forget()
        self.login_frame.pack(pady=30)
        self.username_entry.delete(0, tk.END)
        self.password_entry.delete(0, tk.END)
        self.otp_entry.delete(0, tk.END)
        self.user = None

    # =====================
    # Registration
    # =====================
    def register_user(self):
        username = self.new_user_entry.get()
        password = self.new_pass_entry.get()
        if username in USER_DB or username in PENDING_USERS:
            messagebox.showerror("Error", "Username already exists or waiting for approval.")
            return
        PENDING_USERS[username] = {
            "role": "user",
            "approved": False,
            "locked": False,
            "password_hash": hash_password(password),
            "totp_secret": pyotp.random_base32()
        }
        messagebox.showinfo("Registration", "Request submitted. Wait for admin approval.")
        self.back_to_login()

    # =====================
    # Login + OTP
    # =====================
    def login(self):
        username = self.username_entry.get()
        password = self.password_entry.get()

        # Case 1: Unknown user
        if username not in USER_DB:
            log_security_event(f"Failed login with unknown user: {username}")
            messagebox.showerror("Not Allowed", "User not registered. Please register first.")
            return

        # Case 2: Locked account
        if USER_DB[username]["role"] != "admin" and USER_DB[username].get("locked", False):
            messagebox.showerror("Locked", "Your account is locked. Contact Admin.")
            log_security_event(f"Locked account tried to login: {username}")
            return

        # Case 3: Check password
        if verify_password(USER_DB[username]["password_hash"], password):
            FAILED_ATTEMPTS[username] = 0
            if not USER_DB[username]["approved"]:
                messagebox.showerror("Access Denied", "Your account is not approved by Admin yet.")
                return
            self.user = username
            create_qr_code(username, USER_DB[username]["totp_secret"])
            self.login_frame.pack_forget()
            self.otp_frame.pack(pady=30)
        else:
            # Wrong password
            FAILED_ATTEMPTS[username] = FAILED_ATTEMPTS.get(username, 0) + 1
            log_security_event(f"Failed login attempt for {username} (Attempt {FAILED_ATTEMPTS[username]})")
            if username != "admin" and FAILED_ATTEMPTS[username] >= MAX_ATTEMPTS:
                USER_DB[username]["locked"] = True
                save_users()
                log_security_event(f"Account locked due to too many failed attempts: {username}")
                messagebox.showerror("Locked", f"Account {username} has been locked after {MAX_ATTEMPTS} failed attempts.")
            else:
                messagebox.showerror("Login Failed", "Invalid username or password")

    def verify_otp(self):
        entered_otp = self.otp_entry.get()
        totp = pyotp.TOTP(USER_DB[self.user]["totp_secret"])
        if totp.verify(entered_otp):
            self.otp_frame.pack_forget()
            self.main_frame.pack(pady=20)
            self.welcome_label.config(text=f"Welcome {self.user}! Role: {USER_DB[self.user]['role']}")
            self.logout_button.pack(pady=5)

            if USER_DB[self.user]["role"] == "admin":
                tk.Button(self.main_frame, text="Approve Users", command=self.show_pending).pack(pady=5)
                tk.Button(self.main_frame, text="View Users", command=self.show_all_users).pack(pady=5)
                tk.Button(self.main_frame, text="Unlock Users", command=self.unlock_user).pack(pady=5)
                tk.Button(self.main_frame, text="View Security Log", command=self.view_security_log).pack(pady=5)
        else:
            messagebox.showerror("OTP Failed", "Invalid OTP")

    # =====================
    # Password Strength
    # =====================
    def evaluate_password(self):
        password = self.check_entry.get()
        result = check_password_strength(password)
        feedback = f"Strength: {result['score']} (Entropy: {result['entropy']} bits)\n"
        if is_common_password(password):
            feedback += "⚠ This password is too common!\n"

        feedback += "Suggestions:\n"
        tips = [
            "Use at least 12–16 characters.",
            "Include uppercase, lowercase, numbers, and symbols.",
            "Avoid dictionary words and names.",
            "Don’t use predictable patterns (1234, qwerty).",
            "Avoid repeating characters or sequences.",
            "Use a passphrase (multiple random words).",
            "Don’t reuse old passwords.",
            "Consider using a password manager."
        ]
        for tip in tips:
            feedback += f"• {tip}\n"
        self.result_label.config(text=feedback, fg="blue", justify="left")

    # =====================
    # Admin Features
    # =====================
    def show_pending(self):
        if not PENDING_USERS:
            messagebox.showinfo("No Pending", "No users waiting for approval.")
            return
        for username in list(PENDING_USERS.keys()):
            if messagebox.askyesno("Approve User", f"Approve {username}?"):
                USER_DB[username] = PENDING_USERS.pop(username)
                USER_DB[username]["approved"] = True
                save_users()
                create_qr_code(username, USER_DB[username]["totp_secret"])
                log_security_event(f"User approved: {username}")
                messagebox.showinfo("Approved", f"{username} approved!")

    def show_all_users(self):
        all_users = "Approved Users:\n"
        for username, data in USER_DB.items():
            all_users += f"- {username} ({data['role']}) {'[LOCKED]' if data.get('locked', False) else ''}\n"
        if PENDING_USERS:
            all_users += "\nPending Users:\n"
            for username in PENDING_USERS.keys():
                all_users += f"- {username} (awaiting approval)\n"
        messagebox.showinfo("All Users", all_users)

    def unlock_user(self):
        locked_accounts = [u for u, d in USER_DB.items() if d.get("locked", False) and d["role"] != "admin"]
        if not locked_accounts:
            messagebox.showinfo("Unlock User", "No locked user accounts found.")
            return
        top = tk.Toplevel()
        top.title("Unlock User Accounts")
        tk.Label(top, text="Select a user to unlock:").pack(pady=10)
        for username in locked_accounts:
            def unlock(u=username):
                USER_DB[u]["locked"] = False
                FAILED_ATTEMPTS[u] = 0
                save_users()
                log_security_event(f"Admin unlocked account: {u}")
                messagebox.showinfo("Unlocked", f"{u} has been unlocked.")
                top.destroy()
            tk.Button(top, text=username, command=unlock).pack(pady=5)

    def view_security_log(self):
        if not os.path.exists(SECURITY_LOG_FILE):
            messagebox.showinfo("Security Log", "No logs found.")
            return
        with open(SECURITY_LOG_FILE, "r") as f:
            logs = json.load(f)
        log_text = "\n".join([f"{log['time']} - {log['event']}" for log in logs])
        top = tk.Toplevel()
        top.title("Security Log")
        text_widget = tk.Text(top, wrap="word", width=80, height=20)
        text_widget.insert("1.0", log_text)
        text_widget.config(state="disabled")
        text_widget.pack(padx=10, pady=10)

# =========================
# Run the App
# =========================
if __name__ == "__main__":
    root = tk.Tk()
    app = PasswordCheckerApp(root)
    root.mainloop()
