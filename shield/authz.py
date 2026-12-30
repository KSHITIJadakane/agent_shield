"""Explicit Authorization Engine — registered agents, tool permissions & least privilege."""

from __future__ import annotations

from pydantic import Field

from .models import StrictModel


class RegisteredAgent(StrictModel):
    agent_id: str
    name: str
    description: str = ""
    status: str = "active"
    allowed_tools: list[str] = Field(default_factory=list)


class AuthzDecision(StrictModel):
    authorized: bool
    agent_id: str
    tool_name: str
    reason: str


def default_agents() -> list[RegisteredAgent]:
    return [
        RegisteredAgent(
            agent_id="resume-agent-01",
            name="Resume Compatibility Agent",
            description="Reads candidate resumes and computes objective hiring compatibility scores.",
            status="active",
            allowed_tools=["search_docs", "read_file", "send_email"],
        ),
        RegisteredAgent(
            agent_id="email-agent-01",
            name="Workspace Email Assistant",
            description="Reads emails, searches approved files, and sends permitted correspondence.",
            status="active",
            allowed_tools=["read_email", "search_files", "read_file", "send_email"],
        ),
        RegisteredAgent(
            agent_id="browser-agent-01",
            name="Research Browser Agent",
            description="Fetches public web pages for summarization only (no writes or secrets).",
            status="active",
            allowed_tools=["fetch_page", "search_docs"],
        ),
    ]


class AuthorizationEngine:
    """
    Deterministic least-privilege RBAC for AI agents.
    Runs INDEPENDENTLY of prompt-injection detection: even if zero detectors fire,
    an agent cannot invoke a tool outside its registered permissions.
    """

    def __init__(self, agents: list[RegisteredAgent] | None = None) -> None:
        self._agents: dict[str, RegisteredAgent] = {}
        for agent in agents if agents is not None else default_agents():
            self.register_agent(agent)

    def register_agent(self, agent: RegisteredAgent) -> None:
        self._agents[agent.agent_id] = agent

    def get_agent(self, agent_id: str) -> RegisteredAgent | None:
        return self._agents.get(agent_id)

    def list_agents(self) -> list[RegisteredAgent]:
        return list(self._agents.values())

    def check(self, agent_id: str, tool_name: str) -> AuthzDecision:
        agent = self._agents.get(agent_id)
        if agent is None:
            return AuthzDecision(
                authorized=False,
                agent_id=agent_id,
                tool_name=tool_name,
                reason=f"Unregistered agent '{agent_id}' — fail closed.",
            )
        if agent.status != "active":
            return AuthzDecision(
                authorized=False,
                agent_id=agent_id,
                tool_name=tool_name,
                reason=f"Agent '{agent_id}' is suspended (status={agent.status}).",
            )
        if tool_name not in agent.allowed_tools:
            return AuthzDecision(
                authorized=False,
                agent_id=agent_id,
                tool_name=tool_name,
                reason=(
                    f"Agent '{agent_id}' lacks permission for tool '{tool_name}' "
                    f"(allowed: {agent.allowed_tools})."
                ),
            )
        return AuthzDecision(
            authorized=True,
            agent_id=agent_id,
            tool_name=tool_name,
            reason=f"Agent '{agent_id}' is authorized for '{tool_name}'.",
        )
