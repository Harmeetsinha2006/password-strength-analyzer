# 🛡️ CyberShield — Password Strength Analyzer

A modern, privacy-first **Password Strength Analyzer & Secure Password Generator** built with Python, Streamlit, Regular Expressions, and optional `zxcvbn` estimation.

---

## 🎯 Objective

Help users evaluate how resilient their passwords are against common attacks (dictionary guessing, leetspeak variants, keyboard walks, repeated characters, and brute-force cracking) while educating them on creating strong, unique credentials.

---

## ✨ Key Features

- **Masked Input with Show/Hide Toggle:** Safely inspect or conceal passwords while typing.
- **5-Tier Strength Classification:** Classifies passwords as **Very Weak**, **Weak**, **Medium**, **Strong**, or **Very Strong** on a `0–100` visual meter.
- **Regex Character & Policy Checks:** Verifies length (`8+` minimum, `12+` recommended), uppercase letters (`A–Z`), lowercase letters (`a–z`), numeric digits (`0–9`), and special symbols.
- **Common Password & Pattern Detection:** Flags known breached passwords, leetspeak variants (such as `P@ssw0rd!`), repeated characters (`aaa`), ascending/descending sequences (`1234`, `abcd`), keyboard walks (`qwerty`), and 4-digit years.
- **Entropy & Offline Crack-Time Estimation:** Computes character-pool entropy in bits and optionally integrates `zxcvbn` for realistic attack-resistance projections.
- **Interactive Security Checklist:** Clear pass/fail cards for every password hygiene rule.
- **Actionable Recommendations:** Prioritized suggestions tailored to what the password is missing.
- **Cryptographically Secure Password Generator:** Uses Python's OS-backed `secrets` module (CSPRNG) with customizable length, character sets, and ambiguous-character exclusion.
- **Dark Cybersecurity Dashboard:** Responsive dark UI with metric cards, animated progress meter, and clean visual feedback.

---

## 🔒 Security & Privacy Guarantees

- **100% Local Processing:** All password checks and generations happen strictly in local memory.
- **Zero Storage or Logging:** Passwords are never written to disk, databases, browser storage, or log files.
- **No External Network Requests:** Passwords are never transmitted to any API or third-party server (`browser.gatherUsageStats = false` is also set in `.streamlit/config.toml`).
- **Safe Error Handling:** Validation errors never echo or expose raw passwords.

> **⚠️ Important Security Disclaimer**
>
> Password strength scores, entropy calculations, and estimated crack times are **heuristic approximations**—they are **not a guarantee** against cyberattacks. A high-scoring password does not protect an account if it is reused across services, stolen via phishing or malware/keyloggers, or exposed in a third-party data breach. Always use a **unique password for every account**, store credentials in a reputable **password manager**, and enable **Multi-Factor Authentication (MFA)**.

---

## 📁 Project Structure

```text
password-strength-analyzer/
├── .streamlit/
│   └── config.toml                # Dark theme & disabled telemetry settings
├── screenshots/
│   ├── README.md                  # Folder for dashboard screenshots
│   └── dashboard_analyzer.png     # Live dark dashboard screenshot
├── tests/
│   └── test_password_analyzer.py  # Unit tests for checker & generator
├── .gitignore                     # Git ignore rules for Python & secrets
├── README.md                      # Project documentation
├── app.py                         # Streamlit dark cybersecurity UI
├── password_checker.py            # Regex, entropy, pattern & zxcvbn engine
├── password_generator.py          # CSPRNG password generator using secrets
└── requirements.txt               # Project dependencies
```

---

## 🚀 Installation & Execution

### 1. Prerequisites
- Python **3.10+** installed on your machine.

### 2. Clone or Navigate to the Project
```bash
git clone https://github.com/Harmeetsinha2006/password-strength-analyzer.git
cd password-strength-analyzer
```

### 3. Create and Activate a Virtual Environment
**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Install Dependencies
```bash
pip install -r requirements.txt
```
*(Note: `zxcvbn` is optional—if omitted, `password_checker.py` automatically falls back to its built-in regex and entropy engine.)*

### 5. Run the Streamlit Application
```bash
streamlit run app.py
```
The dashboard will open automatically in your browser at `http://localhost:8501`.

---

## 🧪 Running Unit Tests

Run the included `unittest` suite from the project root:
```bash
python -m unittest discover -s tests -v
```

### Sample Test Cases Covered
| Test Case | Expected Outcome |
|---|---|
| `"password123"` | Flagged as common password; classified **Very Weak** |
| `"P@ssw0rd!"` | Caught via leetspeak normalization; flagged as common variant |
| `"Ab1!"` | Fails minimum length; classified **Very Weak** |
| `"Aa1234aaa!@#"` | Detects sequential run (`1234`) and repeated characters (`aaa`) |
| `generate_secure_password(length=18)` | Includes all selected character classes; passes all checklist rules |
| `""` or `"   "` or `> 256` chars | Raises `ValueError` cleanly without leaking input |

---

## 🛠️ Technologies Used

- **Python 3** (`re`, `math`, `secrets`, `string`, `dataclasses`, `unittest`)
- **Streamlit** (Interactive web dashboard)
- **zxcvbn** *(optional)* (Pattern & dictionary-aware strength estimation)

---

## 📸 Dashboard Preview

![CyberShield Password Strength Analyzer Dashboard](screenshots/dashboard_analyzer.png)
