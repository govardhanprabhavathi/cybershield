FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install uv package manager
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv

# Copy dependency specifications
COPY pyproject.toml .

# Install dependencies using uv
RUN uv pip install --system -r <(uv pip compile pyproject.toml)

# Copy backend app and shared CyberShield domain packages
COPY apps/ecommerce-backend/app ./app
COPY agents ./agents
COPY security ./security
COPY services ./services
COPY telemetry ./telemetry
COPY simulators ./simulators
COPY experiments ./experiments

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
