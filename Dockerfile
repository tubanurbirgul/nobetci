# Nöbetçi – mini SIEM paneli
#   docker compose up --build      ->  http://127.0.0.1:5000
# Demo hesaplarının şifreleri: docker compose logs nobetci
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    NOBETCI_KURALLAR=/app/rules \
    NOBETCI_DB=/data/nobetci.db

WORKDIR /app
COPY pyproject.toml README.md ./
COPY nobetci ./nobetci
COPY rules ./rules
RUN pip install . \
    && useradd --create-home --uid 10001 nobetci \
    && mkdir /data && chown nobetci:nobetci /data

# Uygulama root olmayan bir kullanıcıyla çalışır; yazılabilir tek yer /data
USER nobetci
WORKDIR /data
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/', timeout=4)"

ENTRYPOINT ["python", "-m", "nobetci"]
# Konteyner içinde 0.0.0.0 dinlenir; dışarıya sadece 127.0.0.1'e açılır (docker-compose.yml)
CMD ["panel", "--demo", "--host", "0.0.0.0"]
