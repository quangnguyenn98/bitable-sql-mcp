FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY server.py /app/server.py

USER 65534:65534
EXPOSE 8080

ENTRYPOINT ["python3", "/app/server.py"]
CMD ["--config", "/etc/lark-mcp/tenants.json", "--host", "0.0.0.0", "--port", "8080"]
