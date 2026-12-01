FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=10000 \
    NETSHIELD_HOST=0.0.0.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /bin/bash netshield
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/database /app/logs /app/reports/generated \
    && chown -R netshield:netshield /app

USER netshield

EXPOSE 10000

CMD ["python", "-u", "serve.py"]
