# Task 3 – Secure Code Assessment

## Project Overview

This project is developed as part of the CodSoft Cybersecurity Internship. It demonstrates common security vulnerabilities in a Python login application and shows how these vulnerabilities can be reduced through secure coding practices.

The project contains two applications:

- **Vulnerable Login Application:** Demonstrates common security weaknesses using fake demo credentials.
- **Secure Login Application:** Implements password hashing, random salts, input validation, and secure authentication practices.

Both applications run locally. They do not connect to external systems or open network connections.

## Project Structure

```text
Task_3_Secure_Code_Assessment/
│
├── vulnerable_app/
│   └── login_app.py
│
├── secure_app/
│   └── secure_login.py
│
├── security_reports/
│   └── vulnerability_assessment.md
│
├── tests/
│   └── test_secure_login.py
│
├── screenshots/
│   ├── unit_test_results.png
│   ├── bandit_combined_scan.png
│   └── bandit_secure_scan.png
│
├── requirements.txt
└── README.md
```

## Technologies Used

- Python 3
- Visual Studio Code
- Bandit – Python security analysis
- Python Unittest – Automated testing
- Git and GitHub – Version control

## Requirements

- Python 3.9 or newer
- pip

The secure application uses Python standard libraries. Bandit is used for static security analysis.

## Installation and Setup

Open the project folder in VS Code and run the following commands in the terminal:

```powershell
python -m venv .venv
.\.