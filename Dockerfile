FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY cloudguard_iam ./cloudguard_iam

RUN pip install --no-cache-dir . && useradd -m -u 1000 auditor
USER auditor

ENTRYPOINT ["cloudguard-iam"]
CMD ["--help"]
