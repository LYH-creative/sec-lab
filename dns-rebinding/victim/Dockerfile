FROM python:3.12-alpine
WORKDIR /app
COPY victim.py internal.py ./
# 容器常被 Docker 注入 HTTP_PROXY，urllib 会走代理 → DNS 根本不被查询。
ENV no_proxy="*" NO_PROXY="*"
EXPOSE 19500/tcp 19501/tcp
CMD ["python3", "/app/victim.py"]
