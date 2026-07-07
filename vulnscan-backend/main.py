import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from scanner.engine import run_scan

app = FastAPI(title="VulnScan Lite API")

# Setup Cross-Origin Resource Sharing (CORS) so our frontend React app can communicate with it
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str

@app.get("/")
def read_root():
    return {"status": "VulnScan API Gateway is running online"}

@app.post("/api/scan")
def trigger_scan(payload: ScanRequest):
    """Direct scanning endpoint for initial configuration review."""
    results = run_scan(payload.url)
    return {"status": "completed", "results": results}