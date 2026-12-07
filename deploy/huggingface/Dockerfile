# Copy this file into a new Hugging Face Space (SDK: Docker). It builds straight from the GitHub repo,
# so after pushing changes to GitHub, click "Factory rebuild" in the Space settings to update.
FROM python:3.12-slim
ARG REPO=https://github.com/kannan14122006/ai-security-enhancer/archive/refs/heads/main.tar.gz
RUN useradd -m -u 1000 app
WORKDIR /app
ADD $REPO /tmp/src.tar.gz
RUN tar xzf /tmp/src.tar.gz --strip-components=1 && rm /tmp/src.tar.gz \
    && pip install --no-cache-dir -r requirements.txt && chown -R app /app
USER app
ENV SECENHANCER_HOSTED=1 SECENHANCER_BACKEND=groq PORT=7860 PYTHONUNBUFFERED=1
EXPOSE 7860
CMD ["python", "-m", "secenhancer", "ui", "--host", "0.0.0.0", "--no-browser"]
