# Engine image: the API only. The runners have their own images.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/engine

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY tessera ./tessera

EXPOSE 8000
CMD ["uvicorn", "tessera.server:app", "--host", "0.0.0.0", "--port", "8000"]
