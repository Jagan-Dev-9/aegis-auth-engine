from fastapi import FastAPI, Depends
from aegis.config import settings
from aegis.errors import register_exception_handlers
from aegis.auth import router as auth_router, UserPublic, UserRecord, get_current_user

app = FastAPI(title="Aegis Auth Engine", version="0.1.0")
register_exception_handlers(app)

app.include_router(auth_router)


@app.get("/health")
async def health_function():
    return {"status": "ok", "environment": settings.ENVIRONMENT}


@app.get("/me",response_model=UserPublic)
async def get_me(current_user: UserRecord = Depends(get_current_user)) -> UserPublic:
    return UserPublic(id=current_user.id,email=current_user.email)