# Sentinel IDS: Flask API + dashboard in one container
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=5000

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py utils.py ./
COPY ids/ ids/
COPY model/ model/
COPY templates/ templates/
COPY static/ static/
COPY output/ output/

EXPOSE 5000

CMD ["python", "app.py"]