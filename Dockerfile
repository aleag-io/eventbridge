FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app
COPY main.py /app/main.py

EXPOSE 5514/tcp
EXPOSE 5514/udp
EXPOSE 8088/tcp

CMD ["python", "/app/main.py"]
