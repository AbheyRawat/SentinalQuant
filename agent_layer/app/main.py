"""
SentinelQuant — Agentic Reasoning Layer
Entry point for Agent A (Threat Researcher) and Agent B (Financial Analyst).
"""

from dotenv import load_dotenv, find_dotenv
load_dotenv(find_dotenv())  # Load .env from project root before anything else

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.routes import analyze, risk

app = FastAPI(
    title="SentinelQuant Agent Layer",
    description="Agentic Reasoning Layer — Agent A (Threat Researcher) + Agent B (Financial Analyst).",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(analyze.router)
app.include_router(risk.router)


@app.get("/")
def root():
    """Health check for the Agent Layer."""
    return {"message": "SentinelQuant Agent Layer is active."}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8001, reload=True)
