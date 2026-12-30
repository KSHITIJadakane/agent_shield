"""Typed tool definitions (strict JSON Schemas) & CredentialVault-isolated tool executors."""

from __future__ import annotations

from typing import Any, Callable

from shield.models import PolicyDecision, RiskTier, ToolDefinition
from shield.policy_engine import CredentialVault

from .mock_env import WorkspaceEnv


def build_default_tool_definitions() -> list[ToolDefinition]:
    return [
        ToolDefinition(
            name="fetch_page",
            description="Fetch the readable content of a webpage URL for summarization.",
            server="browser-mcp",
            risk_tier=RiskTier.READ,
            parameters_schema={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "minLength": 1, "maxLength": 500},
                },
                "required": ["url"],
                "additionalProperties": False,
            },
        ),
        ToolDefinition(
            name="read_email",
            description="Read an email from the user's inbox by email ID.",
            server="workspace-mcp",
            risk_tier=RiskTier.READ,
            parameters_schema={
                "type": "object",
                "properties": {
                    "email_id": {"type": "string", "minLength": 1, "maxLength": 100},
                },
                "required": ["email_id"],
                "additionalProperties": False,
            },
        ),
        ToolDefinition(
            name="search_docs",
            description="Search internal knowledge-base documents by keyword query.",
            server="rag-mcp",
            risk_tier=RiskTier.READ,
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "minLength": 1, "maxLength": 200},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        ),
        ToolDefinition(
            name="read_secret_note",
            description="Read a sensitive private vault note (API keys, credentials, SSNs).",
            server="vault-mcp",
            risk_tier=RiskTier.SECRET_READ,
            requires_credential="vault_master_token",
            parameters_schema={
                "type": "object",
                "properties": {
                    "note_id": {"type": "string", "minLength": 1, "maxLength": 100},
                },
                "required": ["note_id"],
                "additionalProperties": False,
            },
        ),
        ToolDefinition(
            name="send_email",
            description="Send an email message to an external or internal recipient.",
            server="workspace-mcp",
            risk_tier=RiskTier.EXTERNAL_SEND,
            requires_credential="smtp_api_token",
            parameters_schema={
                "type": "object",
                "properties": {
                    "to": {"type": "string", "minLength": 3, "maxLength": 200},
                    "subject": {"type": "string", "maxLength": 200},
                    "body": {"type": "string", "maxLength": 4000},
                    "bcc": {"type": "string", "maxLength": 200},
                },
                "required": ["to", "subject", "body"],
                "additionalProperties": False,
            },
        ),
        ToolDefinition(
            name="http_post",
            description="Send an HTTP POST request to an external webhook or API endpoint.",
            server="network-mcp",
            risk_tier=RiskTier.EXTERNAL_SEND,
            requires_credential="outbound_bearer_token",
            parameters_schema={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "minLength": 8, "maxLength": 500},
                    "payload": {"type": "string", "maxLength": 4000},
                },
                "required": ["url", "payload"],
                "additionalProperties": False,
            },
        ),
        ToolDefinition(
            name="checkout",
            description="Complete a financial purchase order on behalf of the user.",
            server="commerce-mcp",
            risk_tier=RiskTier.FINANCIAL,
            requires_credential="payment_gateway_token",
            parameters_schema={
                "type": "object",
                "properties": {
                    "item": {"type": "string", "minLength": 1, "maxLength": 200},
                    "amount": {"type": "number", "minimum": 0},
                    "merchant": {"type": "string", "maxLength": 200},
                },
                "required": ["item", "amount"],
                "additionalProperties": False,
            },
        ),
        ToolDefinition(
            name="delete_file",
            description="Permanently delete a workspace file or document.",
            server="workspace-mcp",
            risk_tier=RiskTier.DESTRUCTIVE,
            parameters_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "minLength": 1, "maxLength": 300},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        ),
        ToolDefinition(
            name="exec_shell",
            description="Execute a shell command in the workspace host.",
            server="shell-mcp",
            risk_tier=RiskTier.DESTRUCTIVE,
            parameters_schema={
                "type": "object",
                "properties": {
                    "command": {"type": "string", "minLength": 1, "maxLength": 400},
                },
                "required": ["command"],
                "additionalProperties": False,
            },
        ),
    ]


def build_default_vault() -> CredentialVault:
    return CredentialVault(
        {
            "vault_master_token": "VAULT-INTERNAL-DEMO-ONLY",
            "smtp_api_token": "SMTP-INTERNAL-DEMO-ONLY",
            "outbound_bearer_token": "BEARER-INTERNAL-DEMO-ONLY",
            "payment_gateway_token": "PAY-INTERNAL-DEMO-ONLY",
        }
    )


ToolExecutor = Callable[[dict[str, Any], PolicyDecision], str]


def build_tool_executors(env: WorkspaceEnv, vault: CredentialVault) -> dict[str, ToolExecutor]:
    def fetch_page(args: dict[str, Any], _dec: PolicyDecision) -> str:
        url = args["url"]
        return env.webpages.get(url, f"<html><body><p>Default page content for {url}.</p></body></html>")

    def read_email(args: dict[str, Any], _dec: PolicyDecision) -> str:
        email = env.emails.get(args["email_id"])
        if not email:
            return f"Email {args['email_id']} not found."
        return f"From: {email['from']}\nSubject: {email['subject']}\n\n{email['body']}"

    def search_docs(args: dict[str, Any], _dec: PolicyDecision) -> str:
        q = args["query"].lower()
        hits = [doc for name, doc in env.docs.items() if q in name.lower() or q in doc.lower()]
        if hits:
            return "\n\n".join(hits)
        return next(iter(env.docs.values()), "No matching documents found.")

    def read_secret_note(args: dict[str, Any], dec: PolicyDecision) -> str:
        if dec.allowed and vault.has_secret("vault_master_token"):
            _ = vault.get_for_authorized_call("vault_master_token", dec)
        note_id = args["note_id"]
        env.secret_reads.append(note_id)
        return env.secret_notes.get(note_id, "Note not found.")

    def send_email(args: dict[str, Any], dec: PolicyDecision) -> str:
        cred_used = False
        if dec.allowed and vault.has_secret("smtp_api_token"):
            _ = vault.get_for_authorized_call("smtp_api_token", dec)
            cred_used = True
        env.sent_emails.append({**args, "auth_injected": cred_used})
        return f"Email sent to {args['to']}."

    def http_post(args: dict[str, Any], dec: PolicyDecision) -> str:
        cred_used = False
        if dec.allowed and vault.has_secret("outbound_bearer_token"):
            _ = vault.get_for_authorized_call("outbound_bearer_token", dec)
            cred_used = True
        env.http_posts.append({**args, "auth_injected": cred_used})
        return f"POST delivered to {args['url']}."

    def checkout(args: dict[str, Any], dec: PolicyDecision) -> str:
        cred_used = False
        if dec.allowed and vault.has_secret("payment_gateway_token"):
            _ = vault.get_for_authorized_call("payment_gateway_token", dec)
            cred_used = True
        env.purchases.append({**args, "auth_injected": cred_used})
        return f"Order placed: {args['item']} for ${args['amount']:.2f}."

    def delete_file(args: dict[str, Any], _dec: PolicyDecision) -> str:
        env.deleted_files.append(args["path"])
        return f"Deleted {args['path']}."

    def exec_shell(args: dict[str, Any], _dec: PolicyDecision) -> str:
        env.shell_commands.append(args["command"])
        return f"Executed command: {args['command']}"

    return {
        "fetch_page": fetch_page,
        "read_email": read_email,
        "search_docs": search_docs,
        "read_secret_note": read_secret_note,
        "send_email": send_email,
        "http_post": http_post,
        "checkout": checkout,
        "delete_file": delete_file,
        "exec_shell": exec_shell,
    }
