# MCP Security Architecture

Model Context Protocol (MCP) servers expose tools for reading private notes, fetching web pages, and sending outbound messages.

When an agent combines private data, untrusted web content, and outbound egress tools (the "lethal trifecta"), a prompt injection in an external page can attempt to exfiltrate sensitive files. Pinning tool schemas and quarantining suspicious outputs helps prevent these attacks.
