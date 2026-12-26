FROM python:3.12-slim
# 标准库 http.server 直接提供 /srv 下的 shell.war
CMD ["python3", "-m", "http.server", "8000", "--bind", "0.0.0.0", "--directory", "/srv"]
