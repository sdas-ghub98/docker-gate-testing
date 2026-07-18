# 1. Using a highly outdated, vulnerable base image
FROM python:3.8-slim-buster

WORKDIR /app

# 2. Simulating a hardcoded secret/API key violation
ENV AWS_SECRET_ACCESS_KEY="AKIAIOSFODNN7EXAMPLE" 

COPY . /app

RUN pip install --no-cache-dir flask==1.1.2

EXPOSE 5000

CMD ["python", "app.py"]
