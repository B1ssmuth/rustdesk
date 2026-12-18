FROM python:3.12.12-slim
WORKDIR /srv/management
COPY requirements.txt .
RUN apt-get update && apt-get install -y --no-install-recommends gcc libkrb5-dev libgssapi-krb5-2 msitools osslsigncode openssl \
    && pip install --no-cache-dir -r requirements.txt \
    && apt-get purge -y --auto-remove gcc libkrb5-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=0444 app.py rds.py settings.py migrate.py provision.py local_auth.py ad_sync.py ad_login.py auto_enrollment.py corporate_grants.py managed_ad.py managed_enrollment.py agent_software.py software_deployment.py installer_integrity.py native_windows.py native_contract.py workstation_transfer.py *.sql ./
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
EXPOSE 8080
CMD ["uvicorn", "app:production_app", "--factory", "--host", "0.0.0.0", "--port", "8080", "--no-proxy-headers", "--no-access-log"]
