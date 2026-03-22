from dotenv import load_dotenv, find_dotenv
load_dotenv(find_dotenv())  # Load .env from project root before anything else

from fastapi import FastAPI
from app.routes import scan


app = FastAPI(
    title="SentinelQuant OSINT Data Layer",
    description="A modular data layer for gathering OSINT metrics via domain scanning.",
    version="0.1.0"
)

# Register routes
app.include_router(scan.router)

@app.get("/")
def read_root():
    """Initial check-in point."""
    return {"message": "OSINT Data Layer API is active and ready for scanning."}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
