# AI-Defense-Agent

A defensive security monitoring prototype built with Python, Wazuh, and Streamlit.

## Features

- Collects Windows Security Events (Event ID 4625).
- Collects alerts from a Wazuh manager over SSH.
- Detects repeated failed logon activity using local rules.
- Classifies alerts by severity.
- Displays monitoring information through a Streamlit dashboard.

## Technologies

- Python
- Wazuh
- Streamlit
- Pandas
- Windows Server
- Linux

## Requirements

- Python 3.10 or later
- Windows environment with Wazuh Agent installed
- Accessible Wazuh manager with SSH configured
- Python packages listed in requirements.txt

## Installation

Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
cd AI-Defense-Agent
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:WAZUH_MANAGER_HOST = "YOUR_WAZUH_MANAGER_HOST"
$env:WAZUH_MANAGER_USER = "YOUR_SSH_USERNAME"
python -m src.main
streamlit run dashboard.py
Test-Path "C:\Users\Administrator\AI-Defense-Agent-export\README.md"
