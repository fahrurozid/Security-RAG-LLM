from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.config import DEFAULT_BASE_URL, LLM_MODEL
from app.rag_pipeline import analyze_alert

GUI_DIR = Path(__file__).resolve().parent
DIST_DIR = GUI_DIR / "dist"

app = FastAPI(title="cyber-rag Manual GUI Bridge", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    alert: dict[str, Any] | list[Any]
    model: str = Field(default=LLM_MODEL)
    top_k: int = Field(default=3, ge=1, le=10)
    use_cache: bool = Field(default=True)
    base_url: str = Field(default=DEFAULT_BASE_URL)


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "default_model": LLM_MODEL,
        "default_base_url": DEFAULT_BASE_URL,
    }


@app.post("/api/analyze")
def run_manual_triage(req: AnalyzeRequest) -> dict[str, Any]:
    payload = req.alert[0] if isinstance(req.alert, list) and req.alert else req.alert
    if not isinstance(payload, dict) or not payload:
        raise HTTPException(status_code=400, detail="Alert payload must be a non-empty JSON object.")

    try:
        result = analyze_alert(
            alert=payload,
            top_k=req.top_k,
            base_url=req.base_url,
            model=req.model,
            use_cache=req.use_cache,
        )
        return {
            "report": result.get("report", ""),
            "triage": result.get("triage", {}),
            "metadata": result.get("metadata", {}),
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


if DIST_DIR.is_dir():
    assets_dir = DIST_DIR / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        candidate = DIST_DIR / full_path
        if full_path and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(DIST_DIR / "index.html")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("gui.server:app", host="0.0.0.0", port=8787, reload=False)
