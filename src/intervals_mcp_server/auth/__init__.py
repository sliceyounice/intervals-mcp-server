"""
Hosted (multi-user) authentication for Intervals.icu MCP Server.

When AUTH_MODE=hosted, the server acts as an OAuth 2.1 authorization server for MCP
clients. Users sign in through Intervals.icu OAuth; their Intervals.icu token is stored
encrypted and used for that user's tool calls.
"""
