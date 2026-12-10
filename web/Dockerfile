FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

# The app gets its own user (not root). It may write one thing: its log.
# No config.env (the DB password comes from the environment) and no backups.
RUN useradd --system --no-create-home canteencard \
    && mkdir -p /var/log/canteencard /app/exports \
    && touch /var/log/canteencard/app.log \
    && printf 'receipt,kind,amount\n1,transfer,4.50\n2,topup,20.00\n' > /app/exports/transactions-2026-11.csv \
    && chown -R canteencard:canteencard /var/log/canteencard \
    && chmod 0750 /var/log/canteencard \
    && chmod 0640 /var/log/canteencard/app.log

# Everything after this line runs as canteencard, not root.
USER canteencard

EXPOSE 5000

CMD ["python", "app.py"]
