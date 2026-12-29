# Sandbox image for the deliberately vulnerable sample app.
FROM python:3.11-slim
WORKDIR /srv/shop
COPY requirements.txt app.py ./
RUN pip install --no-cache-dir -r requirements.txt
EXPOSE 5000
CMD ["python", "app.py"]
