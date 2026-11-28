# Backend Aegis-SAST (máy chủ quét và API). Khóa LLM truyền qua biến môi trường, không đưa vào ảnh.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 AEGIS_WORK=/data
WORKDIR /app

COPY requirements-aegis.txt .
RUN pip install -r requirements-aegis.txt

COPY aegis ./aegis
COPY rules ./rules
COPY examples ./examples

VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/v1/status')"

# OPENAI_COMPATIBLE_BASE_URL, OPENAI_COMPATIBLE_API_KEY, OPENAI_COMPATIBLE_MODEL truyền khi chạy (docker run -e ...)
CMD ["python", "-m", "aegis", "serve", "--host", "0.0.0.0", "--port", "8000"]
