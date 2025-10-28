# 🧾 DocuVault – Secure Legal Document Vault with Share & Expiry Links

DocuVault is a secure web-based legal document management system built using Flask (Python) and SQLite.  
It allows users to upload, encrypt, share, and manage documents with password-protected links and automatic expiry options.  
It combines the simplicity of Google Drive and the trust of DigiLocker, designed for security-first environments.

## 🚀 Features

🔐 User Authentication – Secure registration and login system with hashed passwords.  
📁 Document Upload & Encryption – Files are encrypted before being stored locally.  
🔗 Password-Protected Share Links – Generate temporary links to share documents safely.  
♻️ Recycle Bin – Deleted files move to a recycle bin with options to restore or permanently delete.  
⏰ Session Logout on Close – Automatically logs out when the browser window is closed.  
🎨 Modern UI with Animations – Smooth, clean interface using HTML, CSS, and JavaScript.  
🗄️ SQLite Database – Lightweight and self-contained for easy deployment.

Quick start (Windows PowerShell):
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
set DOCUVAULT_MASTER_KEY = "<paste-fernet-key-here>"
set DOCUVAULT_SECRET = "replace-this-secret"
flask db_init
flask run
