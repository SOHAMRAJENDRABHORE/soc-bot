FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    openssh-client \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY backend/ /app/backend/
COPY frontend/ /app/frontend/
COPY main.py /app/
COPY .env.example /app/.env.example

# Create non-root user
RUN useradd -m -u 1000 analyst && chown -R analyst:analyst /app

USER analyst

# Default to API server
CMD ["python", "main.py"]
