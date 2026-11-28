from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from analyzer import analyze

BASE_DIR = Path(__file__).parent

app = FastAPI(title="Scam Checker")


class CheckRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=5000)


@app.get("/")
def home():
    # Seedha website ka page dikhao
    return FileResponse(BASE_DIR / "index.html")


@app.post("/check")
def check(req: CheckRequest):
    # Message sirf check hota hai, kahin save nahi hota.
    return analyze(req.message)