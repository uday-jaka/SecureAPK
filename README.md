# SecureAPK

SecureAPK is a Unified Static Analysis Framework for the Security and Privacy Assessment of Android APKs. It provides an automated, browser-based interface to analyze Android applications for misconfigurations, structural vulnerabilities, and malicious behavior without requiring execution.

## Features

### 1. Single APK Mode (Security + Privacy Assessment)
Analyzes an individual Android application for:
- **Manifest Component Analysis**: Activities, Services, Receivers, and Providers.
- **Permission Analysis**: Dangerous, custom, and privacy-impacting permissions.
- **Inter-Component Communication (ICC)**: Identifies exported components acting as attack surfaces.
- **Privacy Analysis**: Cross-references used permissions against known tracking SDKs.
- **Security Assessment**: Evaluates the structural security posture based on exposed surfaces.
- **Heuristic Risk Scoring**: Calculates an explainable risk score across security, privacy, exposure, and privilege dimensions.

### 2. Multi-APK Mode
Everything in Single APK Mode, plus:
- **Cross-Application ICC Analysis**: Maps intents between different installed applications.
- **Privilege Escalation Candidates**: Identifies structural patterns where a lower-privileged app could potentially exploit an exported component in a higher-privileged app (Higher-Order Privilege Escalation).
- **Consolidated PDF Reports**: Generates a combined analysis report covering the interaction between the supplied APKs.

## Static-Only Analysis Limitation
SecureAPK relies entirely on **static analysis** techniques (parsing AndroidManifest.xml, DEX bytecode ICC/SDK inspection, and structural intent matching). It does **not** execute the APKs dynamically. While static analysis is safer and significantly faster, it cannot detect vulnerabilities or behaviors that are dynamically loaded or heavily obfuscated at runtime. 

## How to Run Locally

### Prerequisites
- Python 3.11+
- Virtual environment (recommended)

### Setup
```bash
# Clone the repository and setup venv
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r backend/requirements.txt

# Run the local development server
cd backend
python -m uvicorn app.main:app --reload
```
The application will be available at `http://localhost:8000`.

## How to Deploy
SecureAPK is fully containerized for production deployment. Please see the [DEPLOYMENT.md](DEPLOYMENT.md) guide for comprehensive instructions on Docker configuration, environment variables (`SECUREAPK_DATA_DIR`, `PORT`), and storage behavior.

## Limitations & Note on Research
- **Multi-APK Success Demo**: To see cross-app privilege escalation in action, you must upload two genuinely distinct APKs that interact with one another. Fabricating results from identical applications will not produce valid chains. 
- **Storage**: By default, SecureAPK runs with ephemeral local storage. Uploaded applications and extracted analysis results will not persist across server restarts unless you configure an external data directory.
