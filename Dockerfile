# Hosted web app (Hugging Face Spaces, Render, Railway, Fly.io...). Set the GROQ_API_KEY secret on the host.
FROM python:3.12-slim
RUN useradd -m -u 1000 app
WORKDIR /app
COPY --chown=app requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=app . .
USER app
ENV SECENHANCER_HOSTED=1 SECENHANCER_BACKEND=groq PORT=7860 PYTHONUNBUFFERED=1
EXPOSE 7860
CMD ["python", "-m", "secenhancer", "ui", "--host", "0.0.0.0", "--no-browser"]
