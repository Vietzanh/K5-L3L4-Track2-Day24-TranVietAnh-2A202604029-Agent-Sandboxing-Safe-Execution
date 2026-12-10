# Image cho cột "srt + container": srt chạy BÊN TRONG container
FROM node:22-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 bubblewrap socat ripgrep ca-certificates && rm -rf /var/lib/apt/lists/*
RUN npm install -g @anthropic-ai/sandbox-runtime@0.0.83
