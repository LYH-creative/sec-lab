FROM python:3.12-alpine
WORKDIR /app
COPY dns_server.py .
EXPOSE 53/udp 19581/tcp
CMD ["python3", "dns_server.py"]
