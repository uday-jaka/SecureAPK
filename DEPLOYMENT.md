# SecureAPK Deployment Guide

SecureAPK is ready for a public demonstration deployment. The deployment process is containerized using Docker to ensure reproducibility of the environment (especially for Androguard and ReportLab dependencies).

## Prerequisites
- Docker
- Git

## Deployment Architecture
- **Web/API**: A single FastAPI container serving both the backend API and the static frontend.
- **Storage**: Ephemeral local storage by default. You can mount a volume to persist data.
- **Port**: Binds to `0.0.0.0` on port `8000` (configurable via `$PORT`).

## Storage Behavior (Important)
By default, this is a **DEMO deployment**.
- Uploaded APKs and analysis results are written to the container's internal filesystem (`/app/data`).
- **Data is ephemeral**: If the container restarts, previous analysis results will be lost.
- To persist data, mount a Docker volume to the data directory (e.g., `-v secureapk_data:/app/data`).

## Configuration (Environment Variables)
The application can be configured with the following environment variables:
- `PORT`: The port the application binds to (default: `8000`).
- `SECUREAPK_DATA_DIR`: The root directory for data storage (default in Docker: `/app/data`).

## Building the Docker Image
From the root of the repository, build the image:
```bash
docker build -t secureapk:latest .
```

## Running the Container

### 1. Ephemeral Demo Mode (Data will be lost on restart)
```bash
docker run -d -p 8000:8000 --name secureapk secureapk:latest
```

### 2. Persistent Mode
```bash
docker run -d -p 8000:8000 -v secureapk_data:/app/data --name secureapk secureapk:latest
```

### 3. Custom Port Configuration
```bash
docker run -d -e PORT=8080 -p 8080:8080 --name secureapk secureapk:latest
```

## Health Check
You can verify the deployment is running by pinging the health endpoint:
```bash
curl http://localhost:8000/health
```
Expected output:
```json
{"status": "ok", "service": "SecureAPK", "version": "0.1.0"}
```

## Security & Resource Limits
The application enforces strict resource limits for public deployment:
- **Max Upload Size**: 200 MB
- **Max Extraction Size**: 500 MB (uncompressed)
- **Max Files in APK**: 10,000 files
- **Zip Slip Protections**: Enabled in the extraction logic.
- **APK Execution**: APKs are **never** executed. Only static analysis is performed.

## Known Deployment Limitations
1. **Multi-APK Mode**: While the infrastructure and logic for Multi-APK cross-application ICC chains and privilege escalation analysis is fully functional, generating meaningful real-world multi-APK results requires uploading two genuinely interacting APKs. Do not upload the same APK twice. 
2. **Ephemeral Storage**: Ensure you mount a volume if you require reports to survive container lifecycle events.
