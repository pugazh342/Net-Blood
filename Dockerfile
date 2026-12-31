# Linux application image (API + built dashboard)
FROM node:20-alpine AS web
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install
COPY . .
RUN npm run build

FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NETBLOOD_HOST=0.0.0.0 NETBLOOD_PORT=8000 NETBLOOD_OPEN_BROWSER=0
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY ai_engine ./ai_engine
COPY run_app.py config.example.toml README.md ./
COPY --from=web /app/dist ./dist
EXPOSE 8000
CMD ["python", "run_app.py"]
