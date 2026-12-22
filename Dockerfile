FROM python:3.12-slim
RUN useradd -r -u 10001 -m appuser
WORKDIR /app
COPY sigpass ./sigpass
COPY manifest ./manifest
COPY schemas ./schemas
USER appuser
EXPOSE 8797
CMD ["python3", "-m", "sigpass.cli", "serve", "--host", "0.0.0.0", "--port", "8797"]
