#!/bin/bash
# App Service (Linux) startup. Zip deploys from Windows drop the execute bit, so restore it.
chmod +x tools/PolicyHelper 2>/dev/null
# ONE worker: sessions are held in memory (bounded); state writes are ETag-protected.
exec gunicorn web:app -w 1 -k uvicorn.workers.UvicornWorker -b 0.0.0.0:8000 --timeout 150
