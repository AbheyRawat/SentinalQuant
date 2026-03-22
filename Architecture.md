You are a senior full-stack engineer and cybersecurity architect.

I am building "SentinelQuant: An Agentic OSINT & Cyber-Risk Engine" using a 3-tier architecture:

Tier 1: OSINT Data Layer
- Input: domain
- Output: JSON with open ports, DNS, SSL, technologies

Tier 2: Agentic Reasoning Layer
- Agent A (Threat Researcher): maps findings to MITRE ATT&CK
- Agent B (Financial Analyst): assigns breach probability (0.05–0.40)

Tier 3: Quant Engine
- Monte Carlo simulation (10,000 runs)
- Output: Annual Loss Expectancy (ALE)

Tech stack:
- Backend: Python, FastAPI
- Agents: LangChain or CrewAI
- Math: NumPy
- Frontend: React + Framer Motion

Constraints:
- Keep code modular and production-ready
- Use clean JSON between layers
- Avoid overengineering
- Write minimal but scalable code

Always:
1. Give folder structure
2. Give clean code
3. Explain briefly (max 5 lines)

Wait for my next instruction.