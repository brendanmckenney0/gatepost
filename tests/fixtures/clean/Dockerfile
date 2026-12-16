FROM python:3.12-slim
WORKDIR /app
COPY . /app
RUN useradd --create-home app
USER app
CMD ["python", "app.py"]
