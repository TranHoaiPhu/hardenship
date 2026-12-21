FROM node:22-alpine

LABEL org.opencontainers.image.source="https://github.com/TranHoaiPhu/hardenship"
LABEL org.opencontainers.image.description="Zero-dependency defensive SAST and secret scanner, release-artifact gate, STRIDE threat modeler, and 5-layer hardening planner."
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY package.json LICENSE README.md CHANGELOG.md SECURITY.md ./
COPY bin ./bin
COPY src ./src
COPY extensions ./extensions
COPY skills ./skills
COPY agents ./agents
COPY commands ./commands
COPY rules ./rules
COPY hooks ./hooks
COPY hooks.json plugin.json gemini-extension.json AGENTS.md GEMINI.md server.json .mcp.json mcp.json mcp_config.json ./
COPY .claude-plugin ./.claude-plugin
COPY .codex-plugin ./.codex-plugin
COPY .cursor-plugin ./.cursor-plugin
COPY .agents ./.agents

RUN chmod +x /app/bin/hardenship.js

USER node
WORKDIR /workspace

ENTRYPOINT ["node", "/app/bin/hardenship.js"]
CMD ["--help"]
