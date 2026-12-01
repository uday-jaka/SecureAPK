FROM python:3.11-slim

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECUREAPK_DATA_DIR=/app/data \
    PORT=8000

# Create working directory
WORKDIR /app

# Install system dependencies if required by androguard or reportlab
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Create the data directory
RUN mkdir -p /app/data

# Change working directory for execution
WORKDIR /app/backend

# Expose the port
EXPOSE $PORT

# Start the application
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
