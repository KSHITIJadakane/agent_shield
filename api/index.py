"""Vercel serverless entrypoint for AgentShield FastAPI + prebuilt React SPA."""

from api.server import app

__all__ = ["app"]
