# Backend Aegis-SAST (máy chủ quét và API). Khóa LLM truyền qua biến môi trường, không đưa vào ảnh.
FROM python:3.12-slim

# git: cần cho quét từ URL Git và cho luồng commit bản vá vào nhánh aegis-fix/*
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 AEGIS_WORK=/data
WORKDIR /app

COPY requirements-aegis.txt .
RUN pip install -r requirements-aegis.txt

COPY aegis ./aegis
COPY rules ./rules
COPY examples ./examples

# Mọi dữ liệu bền (lượt quét, báo cáo, CSDL SQLite, bộ nhớ đệm LLM) nằm dưới AEGIS_WORK=/data
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/v1/status')"

# OPENAI_COMPATIBLE_BASE_URL, OPENAI_COMPATIBLE_API_KEY, OPENAI_COMPATIBLE_MODEL truyền khi chạy (docker run -e ...)
CMD ["python", "-m", "aegis", "serve", "--host", "0.0.0.0", "--port", "8000"]
