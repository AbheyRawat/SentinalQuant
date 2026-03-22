# SentinelQuant: Automated Risk Assessment Engine

SentinelQuant is a technical security tool designed to analyze a website's public attack surface. It automates the process of gathering infrastructure data and uses AI agents to interpret that data into a quantifiable risk score.

## Main Purpose

The project's primary goal is to bridge the gap between raw data collection and security analysis. Instead of manually reviewing port scans and header logs, SentinelQuant:

* Aggregates Telemetry: Automatically pulls port, service, and vulnerability data from Shodan.
* Inspects Configurations: Performs live checks for essential security headers (HSTS, CSP, X-Frame-Options).
* Standardizes Risk: Uses a multi-agent AI workflow to categorize findings by severity and calculate a final 0-100 risk score based on the technical evidence found.

## How the Engine Works

The system operates through a three-stage pipeline:

### 1. Data Collection
The backend uses Shodan's API to identify exposed services and known CVEs. Simultaneously, a custom Python scraper probes the target to verify if modern defensive headers are active.

### 2. Agentic Analysis
The raw data is processed by two specialized AI agents:
* The Researcher: Parses technical strings to identify outdated software and unencrypted protocols, mapping them to a severity scale.
* The Analyst: Receives the researcher's findings and applies a weighted scoring model. It provides "Security Credits" for defensive configurations to ensure the final score is balanced.

### 3. Quantitative Output
The final result is a numerical risk score and a breakdown of "Threat Cards" that explain exactly which technical vulnerabilities contributed to the total.

## Technical Stack

* Backend: FastAPI (Python) for asynchronous scanning.
* Frontend: React and Tailwind CSS for data visualization.
* Intelligence: Gemini 3 Flash for automated threat reasoning.
* Data Sources: Shodan OSINT and live header inspection.

## Setup and Installation

### Prerequisites
You will need API keys for Shodan and Gemini.

### Local Deployment
1. Clone the repository and navigate to the project directory.
2. Create a .env file in the root directory (refer to .env.example for the required keys).
3. Set up the Python virtual environment:
   python -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   uvicorn main:app --reload
4. Start the frontend:
   cd frontend
   npm install
   npm start

## Note
This tool is intended for defensive research and educational use. Always ensure you have explicit permission before performing any form of security analysis on infrastructure you do not manage.
