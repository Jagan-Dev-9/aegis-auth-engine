from fastapi import FastAPI
from pydantic import BaseModel, EmailStr, Field
from aegis.config import settings
from aegis.errors import register_exception_handlers

app = FastAPI(title="Aegis Auth Engine", version="0.1.0")
register_exception_handlers(app)


class DebugPayload(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)


@app.get("/health")
async def health_function():
    return {"status": "ok", "environment": settings.ENVIRONMENT}


@app.post("/debug/validate")
async def function(payload: DebugPayload):
    return {"status": "valid", "email": payload.email}
