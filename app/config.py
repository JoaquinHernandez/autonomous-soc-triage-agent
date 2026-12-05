from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    soc_api_key: str = "CHANGE_ME_TO_A_STRONG_64_CHAR_HEX_KEY"

    llm_api_url: str = "http://localhost:11434/v1/chat/completions"
    llm_api_key: str = "local"
    llm_model: str = "qwen2.5:7b"
    llm_timeout_seconds: int = 45

    misp_url: str = ""
    misp_api_key: str = ""
    misp_verify_tls: bool = True

    thehive_url: str = ""
    thehive_api_key: str = ""
    thehive_verify_tls: bool = True

    shuffle_webhook_url: str = ""
    sqlite_db_path: str = "./data/triage_audit.db"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
