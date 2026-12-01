from typing import Literal
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import SecretStr, Field


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    JWT_ACCESS_SECRET: SecretStr = Field(
        min_length=32
    )  # learn the dif between str vs secretstr
    ACCESS_TOKEN_TTL_SEC: int = Field(default=900, gt=0)  # 15 minutes
    REFRESH_TOKEN_TTL_SEC: int = Field(default=604800, gt=0)  # 7 days
    ENVIRONMENT: Literal["development", "staging", "production"] = "development"


settings = Settings()  # type: ignore
